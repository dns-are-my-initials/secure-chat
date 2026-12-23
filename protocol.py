"""
protocol.py — Shared message format for the secure messaging system.
 
All messages exchanged between client and server are JSON objects
with a 'type' field. This module defines message types and helpers
for serialising/deserialising them over a stream socket.
"""

import json 
import struct

MSG_REGISTER    = "register"     # client -> server: register a username
MSG_REGISTERED  = "registered"   # server -> client: registration confirmed / rejected
MSG_SEND        = "send"         # client -> server: send a message to a recipient
MSG_DELIVER     = "deliver"      # server -> client: deliver an incoming message
MSG_ERROR       = "error"        # server -> client: something went wrong
MSG_LIST        = "list"         # client -> server: list online users
MSG_USERS       = "users"        # server -> client: list of online users

# E2E key-exchange messages
MSG_UPLOAD_KEYS = "upload_keys"  # client -> server: upload public key bundle
MSG_UPLOAD_OPKS = "upload_opks"  # client -> server: replenish one-time prekeys
MSG_KEYS_OK     = "keys_ok"      # server -> client: upload acknowledged
MSG_FETCH_KEYS  = "fetch_keys"   # client -> server: request someone's key bundle
MSG_KEY_BUNDLE  = "key_bundle"   # server -> client: here is the requested bundle
MSG_NEED_OPKS   = "need_opks"    # server -> client: OPK supply low, please replenish

 
HEADER = struct.Struct("!I")   # unsigned int, big-endian, 4 bytes
MAX_MSG_BYTES = 64 * 1024  # 64 KB — messages are text; 10 MB allowed trivial memory pressure
 

def encode(msg: dict) -> bytes:
    """Serialise a dict to length-prefixed JSON bytes."""
    payload = json.dumps(msg).encode("utf-8")
    return HEADER.pack(len(payload)) + payload


def decode_from_buffer(buf: bytearray) -> tuple[dict | None, bytearray]:
    """
    Try to extract one complete message from buf.
    Returns (message_dict, remaining_buffer).
    Returns (None, buf) if there isn't a complete message yet.
    """
    if len(buf) < HEADER.size:
        return None, buf
 
    (length,) = HEADER.unpack_from(buf)
    if length > MAX_MSG_BYTES:
        raise ValueError(f"Message too large: {length} bytes")
 
    end = HEADER.size + length
    if len(buf) < end:
        return None, buf
 
    payload = buf[HEADER.size:end]
    msg = json.loads(payload.decode("utf-8"))
    return msg, bytearray(buf[end:])


def mk_register(username: str) -> dict:
    return {"type": MSG_REGISTER, "username": username}
 
def mk_registered(ok: bool, reason: str = "") -> dict:
    return {"type": MSG_REGISTERED, "ok": ok, "reason": reason}
 
def mk_send(recipient: str, content: str) -> dict:
    return {"type": MSG_SEND, "recipient": recipient, "content": content}
 
def mk_deliver(sender: str, content: str) -> dict:
    return {"type": MSG_DELIVER, "sender": sender, "content": content}
 
def mk_error(reason: str) -> dict:
    return {"type": MSG_ERROR, "reason": reason}
 
def mk_list() -> dict:
    return {"type": MSG_LIST}

def mk_users(users: list[str]) -> dict:
    return {"type": MSG_USERS, "users": users}

def mk_upload_keys(payload: dict) -> dict:
    return {"type": MSG_UPLOAD_KEYS, "payload": payload}

def mk_upload_opks(opks: list) -> dict:
    return {"type": MSG_UPLOAD_OPKS, "opks": opks}

def mk_keys_ok() -> dict:
    return {"type": MSG_KEYS_OK}

def mk_need_opks() -> dict:
    return {"type": MSG_NEED_OPKS}

def mk_fetch_keys(username: str) -> dict:
    return {"type": MSG_FETCH_KEYS, "username": username}

def mk_key_bundle(username: str, bundle: dict) -> dict:
    return {"type": MSG_KEY_BUNDLE, "username": username, "bundle": bundle}