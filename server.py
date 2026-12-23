"""
server.py — Central message broker

  - Accept TCP connections from clients
  - Register usernames (unique per session)
  - Store and serve public key bundles for X3DH key exchange
  - Route opaque encrypted messages (server never sees plaintext)
  - Queue messages for offline users (in-memory)
  - Respond to user-list requests

Run:
  python server.py [--host HOST] [--port PORT]
"""

import asyncio
import argparse
import base64
import logging
import ssl
import time
from pathlib import Path
from collections import defaultdict
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from protocol import (
    encode, decode_from_buffer,
    MSG_REGISTER, MSG_SEND, MSG_LIST,
    MSG_UPLOAD_KEYS, MSG_UPLOAD_OPKS, MSG_FETCH_KEYS,
    mk_registered, mk_deliver, mk_error, mk_users,
    mk_keys_ok, mk_key_bundle, mk_need_opks,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [SERVER] %(levelname)s %(message)s"
)
log = logging.getLogger(__name__)

# Server state

connected: dict[str, asyncio.StreamWriter] = {}
offline_queue: dict[str, list] = defaultdict(list)

# Public key bundles uploaded by each user at registration.
# key_store[username] = {
#   "ik_pub", "ik_sign_pub", "spk_pub", "spk_id", "spk_sig",
#   "opks": [{"id": int, "pub": str}, ...]   ← consumed one-at-a-time
# }
key_store: dict[str, dict] = {}
MAX_QUEUE_PER_USER = 200
MAX_OPKS = 200   # cap total OPKs stored per user to prevent memory exhaustion

# Per-IP connection limiting
MAX_CONNECTIONS_PER_IP = 5
_ip_connections: dict[str, int] = defaultdict(int)

# Per-user message rate limiting (sliding window)
MSG_RATE_LIMIT  = 20    # max messages per MSG_RATE_WINDOW seconds
MSG_RATE_WINDOW = 1.0   # seconds
_msg_rate: dict[str, tuple[int, float]] = {}  # username -> (count, window_start)

# Per-connection handler

async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    peer = writer.get_extra_info("peername")
    ip   = peer[0] if peer else "unknown"

    # Reject connections that exceed the per-IP limit to prevent DoS
    if _ip_connections[ip] >= MAX_CONNECTIONS_PER_IP:
        log.warning("Connection limit reached for %s — rejecting", ip)
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass
        return

    _ip_connections[ip] += 1
    log.info("New connection from %s", peer)

    username: str | None = None
    buf = bytearray()

    try:
        while True:
            # Read a chunk; empty bytes means the client closed the connection
            chunk = await reader.read(4096)
            if not chunk:
                break
            buf.extend(chunk)

            # Process all complete messages in the buffer
            while True:
                msg, buf = decode_from_buffer(buf)
                if msg is None:
                    break
                await dispatch(msg, writer, peer, username_ref := [username])
                username = username_ref[0]  # dispatch may update username

    except (ConnectionResetError, asyncio.IncompleteReadError):
        pass
    except Exception as exc:
        log.exception("Unexpected error for %s: %s", peer, exc)
    finally:
        _ip_connections[ip] = max(0, _ip_connections[ip] - 1)
        if username and connected.get(username) is writer:
            del connected[username]
            # Remove the key bundle so a new client registering the same username
            # cannot silently impersonate the previous owner's identity.
            key_store.pop(username, None)
            log.info("User '%s' disconnected", username)
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass

async def dispatch(msg: dict, writer: asyncio.StreamWriter, peer, username_ref: list):
    """Route one incoming message to the right handler."""
    mtype = msg.get("type")
 
    if mtype == MSG_REGISTER:
        await handle_register(msg, writer, peer, username_ref)

    elif username_ref[0] is None:
        # All subsequent message types require registration first
        await send(writer, mk_error("You must register before sending messages"))

    elif mtype == MSG_SEND:
        await handle_send(msg, writer, username_ref[0])

    elif mtype == MSG_UPLOAD_KEYS:
        await handle_upload_keys(msg, writer, username_ref[0])

    elif mtype == MSG_UPLOAD_OPKS:
        await handle_upload_opks(msg, writer, username_ref[0])

    elif mtype == MSG_FETCH_KEYS:
        await handle_fetch_keys(msg, writer, username_ref[0])

    elif mtype == MSG_LIST:
        await send(writer, mk_users(list(connected.keys())))

    else:
        await send(writer, mk_error(f"Unknown message type: {mtype!r}"))
 
async def handle_register(msg: dict, writer: asyncio.StreamWriter, peer, username_ref: list):
    # Prevent re-registration on an already-registered connection
    if username_ref[0] is not None:
        await send(writer, mk_registered(False, "Already registered as " + username_ref[0]))
        return

    username = msg.get("username", "").strip()
 
    if not username:
        await send(writer, mk_registered(False, "Username cannot be empty"))
        return
 
    if len(username) > 32:
        await send(writer, mk_registered(False, "Username too long (max 32 chars)"))
        return
 
    if not username.isalnum():
        await send(writer, mk_registered(False, "Username must be alphanumeric"))
        return
 
    if username in connected:
        await send(writer, mk_registered(False, f"'{username}' is already taken"))
        return
 
    # Register
    connected[username] = writer
    username_ref[0] = username
    log.info("Registered '%s' from %s", username, peer)
    await send(writer, mk_registered(True))
 
    # Deliver any queued offline messages
    queued = offline_queue.pop(username, [])
    for queued_msg in queued:
        await send(writer, queued_msg)
    if queued:
        log.info("Delivered %d queued message(s) to '%s'", len(queued), username)
 
 
async def handle_send(msg: dict, writer: asyncio.StreamWriter, sender: str):
    recipient = msg.get("recipient", "").strip()
    content   = msg.get("content", "")

    if not recipient:
        await send(writer, mk_error("No recipient specified"))
        return

    if not content:
        await send(writer, mk_error("Message content is empty"))
        return

    # Sliding-window rate limit — reset the counter each MSG_RATE_WINDOW seconds
    now = time.monotonic()
    count, window_start = _msg_rate.get(sender, (0, now))
    if now - window_start > MSG_RATE_WINDOW:
        count, window_start = 0, now
    count += 1
    _msg_rate[sender] = (count, window_start)
    if count > MSG_RATE_LIMIT:
        log.warning("Rate limit exceeded for '%s' — dropping message", sender)
        await send(writer, mk_error("Rate limit exceeded — slow down"))
        return
 
    if recipient == sender:
        await send(writer, mk_error("You cannot message yourself"))
        return
 
    delivery = mk_deliver(sender, content)
 
    if recipient in connected:
        await send(connected[recipient], delivery)
        log.info("Delivered message from '%s' to '%s'", sender, recipient)
    else:     
        queue = offline_queue[recipient]
        if len(queue) >= MAX_QUEUE_PER_USER:
            log.warning(
                "Offline queue full for '%s' (%d messages) — dropping message from '%s'",                    recipient, MAX_QUEUE_PER_USER, sender,
            )
            await send(writer, mk_error(f"Offline queue full for '{recipient}' — message dropped"))
            return
        queue.append(delivery)
        log.info("Queued message from '%s' for offline user '%s'", sender, recipient)
    
LOW_OPK_THRESHOLD = 3   # notify the key owner when their OPK supply falls to this level


async def handle_upload_keys(msg: dict, writer: asyncio.StreamWriter, username: str):
    payload = msg.get("payload")
    if not isinstance(payload, dict):
        await send(writer, mk_error("Invalid key bundle payload"))
        return

    required = {"ik_pub", "ik_sign_pub", "spk_pub", "spk_id", "spk_sig", "opks"}
    if not required.issubset(payload):
        await send(writer, mk_error("Incomplete key bundle"))
        return

    # Validate that spk_sig is a genuine Ed25519 signature of spk_pub under
    # ik_sign_pub. Without this check a user can upload a bundle with a junk
    # signature, causing a ValueError in every client that tries to message them.
    try:
        Ed25519PublicKey.from_public_bytes(
            base64.b64decode(payload["ik_sign_pub"])
        ).verify(
            base64.b64decode(payload["spk_sig"]),
            base64.b64decode(payload["spk_pub"]),
        )
    except (InvalidSignature, Exception):
        await send(writer, mk_error("Invalid SPK signature in key bundle — upload rejected"))
        return

    key_store[username] = {
        "ik_pub":      payload["ik_pub"],
        "ik_sign_pub": payload["ik_sign_pub"],
        "spk_pub":     payload["spk_pub"],
        "spk_id":      payload["spk_id"],
        "spk_sig":     payload["spk_sig"],
        "opks":        list(payload["opks"]),   # mutable list — OPKs consumed over time
    }
    log.info("Stored key bundle for '%s' (%d OPKs)", username, len(payload["opks"]))
    await send(writer, mk_keys_ok())


async def handle_upload_opks(msg: dict, writer: asyncio.StreamWriter, username: str):
    """Append freshly generated OPKs to the existing key bundle."""
    new_opks = msg.get("opks")
    if not isinstance(new_opks, list) or not new_opks:
        await send(writer, mk_error("Invalid OPK list"))
        return
    if username not in key_store:
        await send(writer, mk_error("No key bundle on file — upload a full bundle first"))
        return
    current = len(key_store[username]["opks"])
    if current + len(new_opks) > MAX_OPKS:
        await send(writer, mk_error(f"OPK limit exceeded (max {MAX_OPKS} stored)"))
        return
    key_store[username]["opks"].extend(new_opks)
    total = len(key_store[username]["opks"])
    log.info("Replenished %d OPK(s) for '%s' (total: %d)", len(new_opks), username, total)
    await send(writer, mk_keys_ok())


async def handle_fetch_keys(msg: dict, writer: asyncio.StreamWriter, requester: str):
    target = msg.get("username", "").strip()
    if not target:
        await send(writer, mk_error("No username specified"))
        return
    if target not in key_store:
        await send(writer, mk_error(f"No key bundle found for '{target}'"))
        return

    stored = key_store[target]

    # Pop one OPK so each session gets a unique one-time key
    opk = stored["opks"].pop(0) if stored["opks"] else None
    remaining = len(stored["opks"])
    if remaining == 0:
        log.warning("OPK list exhausted for '%s'", target)
    elif remaining <= LOW_OPK_THRESHOLD:
        log.warning("OPK supply low for '%s' (%d left) — requesting replenishment", target, remaining)
        if target in connected:
            await send(connected[target], mk_need_opks())

    bundle = {
        "ik_pub":      stored["ik_pub"],
        "ik_sign_pub": stored["ik_sign_pub"],
        "spk_pub":     stored["spk_pub"],
        "spk_id":      stored["spk_id"],
        "spk_sig":     stored["spk_sig"],
        "opk":         opk,   # {"id": int, "pub": str} or None
    }
    log.info("Served key bundle for '%s' to '%s'", target, requester)
    await send(writer, mk_key_bundle(target, bundle))


async def send(writer: asyncio.StreamWriter, msg: dict):
    """Write a length-prefixed JSON message and flush."""
    try:
        writer.write(encode(msg))
        await writer.drain()
    except (ConnectionResetError, BrokenPipeError):
        pass

def _build_ssl_context(certfile: str, keyfile: str) -> ssl.SSLContext:
    """
    Build a TLS 1.2+ server context.

    The server authenticates itself to clients using its certificate
    (signed by our CA).  Clients that don't trust the CA will refuse
    to connect, preventing any MITM from impersonating the server.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=certfile, keyfile=keyfile)
    return ctx


async def main(host: str, port: int, certfile: str, keyfile: str):
    ssl_ctx = _build_ssl_context(certfile, keyfile)
    server = await asyncio.start_server(handle_client, host, port, ssl=ssl_ctx)
    addrs = ", ".join(str(s.getsockname()) for s in server.sockets)
    log.info("Listening on %s  (TLS + E2E-encrypted — server sees only ciphertext)", addrs)

    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Prototype message server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", default=9999, type=int)
    parser.add_argument("--cert",    default="certs/server.crt",
                        help="Server TLS certificate (default: certs/server.crt)")
    parser.add_argument("--key",     default="certs/server.key",
                        help="Server TLS private key  (default: certs/server.key)")
    args = parser.parse_args()

    for p in (args.cert, args.key):
        if not Path(p).exists():
            parser.error(f"Certificate file not found: {p}  — run gen_certs.py first")

    asyncio.run(main(args.host, args.port, args.cert, args.key))
 