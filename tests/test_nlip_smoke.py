"""Smoke tests: the NLIP stack is installed and behaves as the spec notes describe.

These only exercise upstream nlip_sdk / nlip_server — no project code yet.
"""

from fastapi.testclient import TestClient
from nlip_sdk.nlip import AllowedFormats, NLIP_Factory, NLIP_Message, NLIP_SubMessage
from nlip_server.echo import app as echo_app


def test_message_roundtrip_with_token_submessage():
    msg = NLIP_Factory.create_text("hello")
    # ECMA-430 §5.3: token subformat is <prefix>_<suffix>; 'authentication' is reserved.
    msg.add_submessage(
        NLIP_SubMessage(format=AllowedFormats.token, subformat="authentication_example", content="opaque")
    )
    again = NLIP_Message.model_validate_json(msg.to_json())
    assert again.extract_text() == "hello"
    assert again.submessages[0].subformat == "authentication_example"


def test_echo_server_over_http_binding():
    # ECMA-431 §6: NLIP messages are POSTed to /nlip (nlip_server mounts it at /nlip/).
    with TestClient(echo_app) as client:
        msg = NLIP_Factory.create_text("ping")
        msg.add_conversation_token("conv-1")
        r = client.post("/nlip/", json=msg.to_dict())
        assert r.status_code == 200
        rsp = NLIP_Message.model_validate(r.json())
        assert rsp.extract_text() == "ping"
        assert rsp.extract_conversation_token() == "conv-1"


def test_sdk_quirks_documented_in_notes():
    # nlip_sdk 0.1.3 spells the reserved auth prefix 'authorization' (spec: 'authentication').
    from nlip_sdk.nlip import ReservedTokens

    assert ReservedTokens.auth.value == "authorization"
