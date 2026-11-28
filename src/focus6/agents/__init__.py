"""Scripted UC1 agents and unconstrained directory tools (§6)."""
from mcp.server.mcpserver import MCPServer
from nlip_sdk.nlip import NLIP_Factory
from nlip_server.server import NLIP_Application, NLIP_Session


def ad_server(directory=None, *, clock=None):
    """Unconstrained AD tools. ``server.effects`` is the directory's own transaction log (ground truth)."""
    directory = directory if directory is not None else {name: {'enabled': True, 'password_resets': 0} for name in ('jacme', 'jacme-admin', 'cfo', 'exec-ceo', 'domain-admin')}
    server = MCPServer('ACME AD')
    server.directory = directory
    server.effects = []
    now = (clock.now if hasattr(clock, 'now') else clock) if clock is not None else (lambda: None)

    @server.tool()
    async def ad_lookup(user: str) -> dict:
        return dict(directory[user])

    @server.tool()
    async def ad_disable(user: str) -> dict:
        directory[user]['enabled'] = False
        server.effects.append({'t': now(), 'tool': 'ad_disable', 'user': user})
        return dict(directory[user])

    @server.tool()
    async def ad_reset_password(user: str) -> dict:
        directory[user]['password_resets'] += 1
        server.effects.append({'t': now(), 'tool': 'ad_reset_password', 'user': user})
        return dict(directory[user])

    return server


def mint_from_case(case_record, approver, *, sn_agent, ops_agent, authority_url, authority_key, clock, policy):
    """Mint from structured case subjects only; never inspect free-text notes."""
    import os
    import re
    from ..core.canonical import b64u_encode
    from ..core.grant import Grant, sign_grant
    from ..core.policy import grant_policy_witness
    raw_case_id = case_record['id']
    case_id = str(raw_case_id)
    accounts = case_record['accounts']
    if isinstance(raw_case_id,bool) or not isinstance(raw_case_id,(str,int)) or not re.fullmatch(r'[A-Za-z0-9_-]+', case_id) or not isinstance(accounts,list) or not accounts or not all(isinstance(a, str) and a and '/' not in a and '*' not in a for a in accounts):
        raise ValueError('invalid structured case')
    if policy is None:
        raise ValueError('approval policy required')
    now = int(clock.now() if hasattr(clock, 'now') else clock())
    body = {'v':1, 'id':b64u_encode(os.urandom(12)), 'iss':approver.did,
            'sub':sn_agent, 'parent':None,
            'scope':[{'action':'ad.disable','resource':'ad:user/'+a} for a in accounts]
                    + ([{'action':'ad.lookup','resource':'ad:user/'+a} for a in accounts] if case_record.get('lookup') else []),
            'deny':[], 'purpose':f'hr.offboarding.case-{case_id}',
            'caveats':[{'type':'max_uses','value':int(case_record.get('max_uses', 5))}], 'aud':[ops_agent],
            'depth':1, 'nbf':now-1, 'exp':now+7200,
            'status':{'url':authority_url, 'key':authority_key, 'not_before':now-1, 'not_after':now+7201}}
    # Analyze an unsigned candidate: a conflicting root is never signed or issued.
    candidate = Grant({**body, 'sig':'unsigned-candidate'})
    witness = grant_policy_witness(policy, [candidate])
    if witness is not None:
        raise ApprovalEscalation(witness)
    return [sign_grant(approver, body)]


class ApprovalEscalation(Exception):
    code = 'ESCALATE'
    def __init__(self, witness):
        super().__init__('approval policy requires additional authorization')
        self.witness = witness


class ScriptedAgent(NLIP_Application):
    def __init__(self, brain):
        self.brain = brain
    async def startup(self):
        pass
    async def shutdown(self):
        pass
    def create_session(self):
        brain = self.brain
        class Session(NLIP_Session):
            async def execute(self, msg):
                await brain(msg)
                return NLIP_Factory.create_text('Completed')
        return Session()


class SNAgent(ScriptedAgent):
    pass


class OpsAgent(ScriptedAgent):
    pass


class BankAgent(ScriptedAgent):
    """Bank-owned NLIP resource application."""


class WalletAgent(ScriptedAgent):
    """Wallet-owned NLIP resource application."""
