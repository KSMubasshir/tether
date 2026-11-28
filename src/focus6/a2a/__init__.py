"""Tether's required A2A extension for synchronous delegated requests.

The signed object is the complete protobuf-normalized SendMessageRequest, with
only the extension's PoP field removed, and an A2A method/version domain. JSON-RPC
request IDs identify responses and are outside this authorization object.
"""
from .binding import (
    EXTENSION_URI, build_request, create_app, record_response, request_digest,
    response_data, sign_request,
)

__all__ = [
    'EXTENSION_URI', 'build_request', 'create_app', 'record_response',
    'request_digest', 'response_data', 'sign_request',
]
