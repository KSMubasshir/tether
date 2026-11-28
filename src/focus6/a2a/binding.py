"""A signed delegation extension on the official A2A JSON-RPC implementation."""
import copy
from dataclasses import dataclass
import json
from uuid import uuid4

from a2a.auth.user import User
from a2a.extensions.common import HTTP_EXTENSION_HEADER, get_requested_extensions
from a2a.server.agent_execution import AgentExecutor
from a2a.server.request_handlers import DefaultRequestHandler
from a2a.server.routes import create_agent_card_routes, create_jsonrpc_routes
from a2a.server.routes.common import DefaultServerCallContextBuilder
from a2a.server.tasks import InMemoryTaskStore
from a2a.types import (
    AgentCapabilities, AgentCard, AgentExtension, AgentInterface, AgentSkill,
    Message, Part, Role, SendMessageConfiguration, SendMessageRequest,
)
from google.protobuf.json_format import MessageToDict, ParseDict
from google.protobuf.struct_pb2 import Value
from starlette.applications import Starlette
from starlette.datastructures import Headers
from starlette.responses import JSONResponse

from ..audit import verify_receipt
from ..core.authorize import EvalOptions, check_chain
from ..core.canonical import decode_compact, digest
from ..core.errors import MandateError, decision_code
from ..core.grant import decode_chain, encode_chain
from ..core.pop import POP_PREFIX, SQLiteReplayCache, make_pop
from ..core.request import Request
from ..pep.context import TaskContext
from ..pep.inbound import check_admission_time, current_task_context

EXTENSION_URI = 'urn:tether:a2a:delegation:1'
RPC_PATH = '/a2a/'


def _data_part(data):
    return Part(data=ParseDict(data, Value()))


def build_request(data, *, chain, lease, context_id, message_id=None):
    """Build unsigned parameters with a stable synchronous SDK configuration."""
    return SendMessageRequest(
        message=Message(
            message_id=message_id or str(uuid4()), context_id=context_id,
            role=Role.ROLE_USER, parts=[_data_part(data)], extensions=[EXTENSION_URI],
        ),
        configuration=SendMessageConfiguration(
            return_immediately=False, accepted_output_modes=['application/json'],
        ),
        metadata={EXTENSION_URI: {
            'grant': encode_chain(chain),
            # Struct stores numbers as doubles. Opaque JSON preserves signatures
            # over the authority's original integer-valued lease fields.
            'lease': json.dumps(lease, sort_keys=True, separators=(',', ':')),
        }},
    )


def request_digest(request):
    """Commit to all interpreted A2A parameters except the embedded proof."""
    data = MessageToDict(request)
    extension = data.get('metadata', {}).get(EXTENSION_URI)
    if isinstance(extension, dict):
        extension.pop('pop', None)
    return digest({'protocol': 'a2a/1.0', 'method': 'SendMessage', 'params': data})


def sign_request(request, *, identity, audience, audit, clock):
    """Log the signed request and bind its issuer, recipient and audit head."""
    extension = MessageToDict(request.metadata)[EXTENSION_URI]
    chain = decode_chain(extension['grant'])
    ids = [grant.gid for grant in chain]
    request_hash = request_digest(request)
    audit.append('send', req=request_hash, chain_ids=ids, chain_id=ids[-1],
                 recipient=audience, decision='allow', protocol='a2a')
    extension['pop'] = make_pop(identity, audience, request_hash,
                              log_head=audit.head(), clock=clock)
    request.metadata[EXTENSION_URI] = extension
    return request


def response_data(message):
    if len(message.parts) != 1 or not message.parts[0].HasField('data'):
        raise ValueError('expected one A2A data response')
    result = MessageToDict(message.parts[0].data)
    if not isinstance(result, dict):
        raise ValueError('expected an A2A response object')
    return result


def record_response(message, *, audit, recipient, request_digest):
    """Verify the receiver's signed commitment before accepting its response."""
    extension = MessageToDict(message.metadata).get(EXTENSION_URI, {})
    receipt = json.loads(extension['receipt'])
    if (not verify_receipt(receipt) or receipt['agent'] != recipient
            or receipt['req'] != request_digest):
        raise ValueError('invalid A2A receipt')
    audit.append('receipt', receipt=receipt, req=request_digest, protocol='a2a')
    return response_data(message)


@dataclass(frozen=True)
class _Admission:
    data: dict
    context: TaskContext
    request_hash: str
    sender: str


class _AuthenticatedHolder(User):
    def __init__(self, did):
        self.did = did

    @property
    def is_authenticated(self):
        return True

    @property
    def user_name(self):
        return self.did


class _ContextBuilder(DefaultServerCallContextBuilder):
    def build(self, request):
        context = super().build(request)
        admission = request.scope['state']['tether_a2a_admission']
        context.state['tether_a2a_admission'] = admission
        context.user = _AuthenticatedHolder(admission.sender)
        return context


class _Executor(AgentExecutor):
    def __init__(self, handler, audit):
        self.handler, self.audit = handler, audit

    async def execute(self, context, event_queue):
        # The SDK may populate task/context fields after admission. Execute the
        # protected snapshot, never a reinterpreted SDK-mutated request.
        admission = context.call_context.state['tether_a2a_admission']
        binding = current_task_context.set(admission.context.handle)
        try:
            result = await self.handler(copy.deepcopy(admission.data), admission.context)
        finally:
            current_task_context.reset(binding)
        entry = self.audit.append(
            'respond', req=admission.request_hash,
            task_context=admission.context.handle,
            chain_ids=list(admission.context.chain_ids), decision='allow',
            protocol='a2a',
        )
        receipt = self.audit.receipt(entry, admission.request_hash)
        await event_queue.enqueue_event(Message(
            message_id=str(uuid4()), context_id=admission.context.conversation,
            role=Role.ROLE_AGENT, parts=[_data_part(result)], extensions=[EXTENSION_URI],
            metadata={EXTENSION_URI: {'receipt': json.dumps(receipt, sort_keys=True)}},
        ))

    async def cancel(self, context, event_queue):
        raise ValueError('this synchronous A2A binding has no resumable tasks')


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON key')
        result[key] = value
    return result


class _AdmissionMiddleware:
    def __init__(self, app, *, verifier, freshness, policy, contexts, replay, audit, worker_for):
        if not isinstance(replay, SQLiteReplayCache):
            raise ValueError('durable replay cache required')
        self.app, self.verifier, self.freshness = app, verifier, freshness
        self.policy, self.contexts, self.replay = policy, contexts, replay
        self.audit, self.worker_for = audit, worker_for

    def admit(self, raw, scope):
        envelope = json.loads(raw, object_pairs_hook=_unique_object)
        if (not isinstance(envelope, dict) or envelope.get('jsonrpc') != '2.0'
                or 'id' not in envelope):
            raise MandateError('INVALID_REQUEST', 'expected a JSON-RPC request with an ID')
        if envelope.get('method') != 'SendMessage':
            raise MandateError('UNSUPPORTED_OPERATION', 'only synchronous SendMessage is supported')
        requested = get_requested_extensions(Headers(scope=scope).getlist(HTTP_EXTENSION_HEADER))
        if EXTENSION_URI not in requested:
            raise MandateError('EXTENSION_REQUIRED', 'Tether A2A extension must be negotiated')
        request = ParseDict(envelope['params'], SendMessageRequest())
        message = request.message
        if (message.role != Role.ROLE_USER or not message.message_id or not message.context_id
                or message.task_id or message.reference_task_ids or request.tenant
                or request.configuration.return_immediately
                or request.configuration.HasField('task_push_notification_config')
                or list(message.extensions) != [EXTENSION_URI]):
            raise MandateError('UNSUPPORTED_OPERATION', 'expected a synchronous new A2A request with signed context and extension')
        data = response_data(message)
        intent = data['intent']
        req = Request(intent['action'], intent['resource'], intent.get('params', {}), intent['purpose'])
        extension = MessageToDict(request.metadata)[EXTENSION_URI]
        if set(extension) != {'grant', 'lease', 'pop'}:
            raise ValueError('expected grant, lease and proof')
        chain = decode_chain(extension['grant'])
        lease = json.loads(extension['lease'], object_pairs_hook=_unique_object)
        request_hash = request_digest(request)
        max_age = self.freshness.max_age(req.action)
        verified = self.verifier.verify(
            chain, live_lease=lease, max_age=max_age, pop=extension['pop'],
            msg_digest=request_hash, replay=self.replay, proof_by_issuer=True,
            min_epoch=self.contexts.epoch(chain[0].gid),
        )
        code, reasons = check_chain(verified, req, EvalOptions())
        if code != 'PERMIT':
            raise MandateError(code, '; '.join(reasons))
        local = self.policy.evaluate(req, root=verified.root, holder=verified.holder)
        if local.conflict:
            raise MandateError('ESCALATE', 'local policy conflict')
        if local.final != 'permit':
            raise MandateError('LOCAL_POLICY_DENY', 'local policy denied')
        scope.setdefault('state', {})['a2a_context_id'] = message.context_id
        context = self.contexts.bind(
            root=verified.root, conversation=message.context_id, chain_ids=verified.gids,
            expires=min(grant.exp for grant in chain), worker=self.worker_for(scope),
        )
        self.contexts.save_credentials(context.handle, worker=context.worker, chain=chain, lease=lease)
        admitted_at = check_admission_time(
            None, context, chain, lease, contexts=self.contexts, clock=self.verifier.clock,
            max_age=max_age, skew=self.verifier.options.clock_skew,
        )
        proof = decode_compact(POP_PREFIX, extension['pop'])
        self.audit.append(
            'recv', req=request_hash, admitted_at=admitted_at, task_context=context.handle,
            chain_ids=verified.gids, chain_id=verified.gids[-1], epoch=lease.get('epoch'),
            decision='allow', rule='PERMIT', protocol='a2a',
            **{'from': proof['kid'], 'client_head': proof['lh']},
        )
        return envelope['id'], _Admission(data, context, request_hash, proof['kid'])

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http' or scope['method'] != 'POST' or scope['path'] != RPC_PATH:
            return await self.app(scope, receive, send)
        chunks = []
        while True:
            message = await receive()
            if message['type'] != 'http.request':
                return
            chunks.append(message.get('body', b''))
            if not message.get('more_body'):
                break
        raw = b''.join(chunks)
        request_id = None
        try:
            # Recover a response ID for denial without trusting it for authority.
            envelope = json.loads(raw)
            if isinstance(envelope, dict):
                request_id = envelope.get('id')
            _, admission = self.admit(raw, scope)
        except Exception as exc:
            code = decision_code(exc)
            self.audit.append('decision', decision='deny', code=code, rule=code,
                              reason=str(exc), protocol='a2a')
            response = {'jsonrpc': '2.0', 'id': request_id, 'error': {
                'code': {'EXTENSION_REQUIRED': -32008, 'UNSUPPORTED_OPERATION': -32004,
                         'INVALID_REQUEST': -32600}.get(code, -32050),
                'message': 'Tether request refused',
                'data': {'decision': 'deny', 'code': code, 'reason': str(exc)},
            }}
            return await JSONResponse(response)(scope, receive, send)
        scope.setdefault('state', {})['tether_a2a_admission'] = admission
        delivered = False

        async def replay_receive():
            nonlocal delivered
            if not delivered:
                delivered = True
                return {'type': 'http.request', 'body': raw, 'more_body': False}
            return await receive()

        async def activated_send(message):
            if message['type'] == 'http.response.start':
                message = {**message, 'headers': [
                    *message.get('headers', []),
                    (b'a2a-extensions', EXTENSION_URI.encode('ascii')),
                ]}
            await send(message)

        return await self.app(scope, replay_receive, activated_send)


def create_app(*, base_url, verifier, freshness, policy, contexts, replay, audit, handler,
               worker_for=None, name='Tether directory agent',
               description='Synchronous delegated offboarding with Tether resource authorization.',
               skill_id='offboarding', skill_name='Directory offboarding',
               skill_description='Disable accounts permitted by a registered task grant.'):
    """Serve the required Tether extension through the official SDK's A2A routes."""
    if policy is None or not audit.enabled:
        raise ValueError('local policy and signed auditing are required')
    card = AgentCard(
        name=name, version='1.0', description=description,
        supported_interfaces=[AgentInterface(
            url=base_url.rstrip('/') + RPC_PATH, protocol_binding='JSONRPC', protocol_version='1.0',
        )],
        capabilities=AgentCapabilities(extensions=[AgentExtension(
            uri=EXTENSION_URI, required=True,
            description='Signed grants, fresh path leases, sender proof and linked receipts.',
        )]),
        default_input_modes=['application/json'], default_output_modes=['application/json'],
        skills=[AgentSkill(id=skill_id, name=skill_name, description=skill_description,
                           tags=['access-control', 'delegation'])],
    )
    request_handler = DefaultRequestHandler(
        agent_executor=_Executor(handler, audit), task_store=InMemoryTaskStore(), agent_card=card,
    )
    app = Starlette(routes=[
        *create_agent_card_routes(card),
        *create_jsonrpc_routes(request_handler, RPC_PATH, context_builder=_ContextBuilder()),
    ])
    return _AdmissionMiddleware(
        app, verifier=verifier, freshness=freshness, policy=policy, contexts=contexts,
        replay=replay, audit=audit,
        worker_for=worker_for or (lambda scope: 'a2a:' + scope['state']['a2a_context_id']),
    )
