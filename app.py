"""
app.py — Web frontend bridge for the secure messaging system.

Starts a local HTTP server and bridges browser interactions to the
existing TCP crypto backend.  No extra dependencies beyond the stdlib
and the cryptography package already required by the project.

Usage:
  python app.py [--host HOST] [--port PORT] [--web-port WEB_PORT]

Then open http://localhost:8080 in your browser.
(Port 5000 is reserved by macOS AirPlay Receiver — use 8080 or pass --web-port.)

Architecture:
  Browser  ←SSE / fetch→  HTTP server (ThreadingHTTPServer, main thread)
                               ↕  thread-safe queue + run_coroutine_threadsafe
           asyncio event loop (background thread)
                               ↕  TLS TCP
                           Chat server (server.py)

The asyncio loop owns all crypto state (sessions, ratchets, key bundles).
HTTP handlers schedule coroutines on that loop and communicate results
back to the browser via a thread-safe Queue that feeds the SSE stream.
"""

import asyncio
import argparse
import json
import logging
import queue
import ssl
import time
import threading
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from pathlib import Path

from protocol import (
    encode, decode_from_buffer,
    MSG_REGISTERED, MSG_DELIVER, MSG_ERROR, MSG_USERS,
    MSG_KEYS_OK, MSG_KEY_BUNDLE, MSG_NEED_OPKS,
    mk_register, mk_send, mk_list,
    mk_upload_keys, mk_upload_opks, mk_fetch_keys,
)
from crypto import (
    LocalKeyBundle, RatchetState, RatchetHeader, X3DHHeader,
    generate_local_keys, generate_opks,
    local_keys_to_upload, public_bundle_from_dict,
    x3dh_send, x3dh_receive,
    ratchet_init_sender, ratchet_init_receiver,
    ratchet_encrypt, ratchet_decrypt,
    sign_message, verify_message_signature,
    fingerprint, b64enc, b64dec, xpub_bytes, edpub_bytes,
    save_keystore, load_keystore,
    NUM_OPKS,
)

logging.basicConfig(
    level=logging.WARNING,
    format="%(asctime)s [WEB] %(levelname)s %(message)s",
)
log = logging.getLogger(__name__)

# ─── shared state ─────────────────────────────────────────────────────────────
# All E2E crypto state is only mutated from the asyncio thread.
# HTTP handlers interact with it solely via run_coroutine_threadsafe().

_loop:   asyncio.AbstractEventLoop | None = None
_writer: asyncio.StreamWriter | None = None

local_keys:          LocalKeyBundle | None = None
my_username:         str = ""
_keystore_path:      str = ""
_keystore_pw:        str = ""

sessions:            dict[str, RatchetState]    = {}
pending_x3dh_hdrs:   dict[str, X3DHHeader]      = {}
peer_signing_keys:   dict                        = {}
pending_key_fetches: dict[str, asyncio.Future]   = {}

# Thread-safe event queue — drained by the SSE handler
_event_queue:     queue.Queue = queue.Queue()
_connected_users: list[str]   = []

STATIC_DIR = Path(__file__).parent / "static"

# ─── event helper ─────────────────────────────────────────────────────────────

def push_event(etype: str, **kw) -> None:
    """Push a JSON-serialisable event onto the SSE queue (thread-safe)."""
    _event_queue.put({"type": etype, **kw})

# ─── asyncio layer ────────────────────────────────────────────────────────────

async def _send_raw(data: bytes) -> None:
    if _writer is None:
        return
    try:
        _writer.write(data)
        await _writer.drain()
    except Exception as exc:
        log.warning("Send failed: %s", exc)


async def _handle_server_message(msg: dict) -> None:
    global _connected_users

    t = msg.get("type")

    if t == MSG_REGISTERED:
        if msg.get("ok"):
            await _send_raw(encode(mk_upload_keys(local_keys_to_upload(local_keys))))
            push_event(
                "registered",
                username=my_username,
                fingerprint=fingerprint(edpub_bytes(local_keys.ik_sign.public_key())),
            )
        else:
            push_event("error", message=f"Registration failed: {msg.get('reason', '?')}")

    elif t == MSG_KEYS_OK:
        pass  # key bundle acknowledged

    elif t == MSG_KEY_BUNDLE:
        uname = msg.get("username")
        fut = pending_key_fetches.pop(uname, None)
        if fut and not fut.done():
            fut.set_result(msg.get("bundle"))

    elif t == MSG_DELIVER:
        _decrypt_and_deliver(msg.get("sender", "?"), msg.get("content", ""))

    elif t == MSG_ERROR:
        push_event("error", message=msg.get("message", "Server error"))

    elif t == MSG_USERS:
        _connected_users = msg.get("users", [])
        push_event("users", users=_connected_users)

    elif t == MSG_NEED_OPKS:
        asyncio.create_task(_replenish_opks())


def _decrypt_and_deliver(sender: str, raw: str) -> None:
    """Decrypt an incoming message and push it to the SSE event queue."""
    try:
        payload = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        push_event("error", message=f"Malformed payload from {sender}")
        return

    try:
        if "x3dh" in payload:
            hdr = X3DHHeader.from_dict(payload["x3dh"])
            sk  = x3dh_receive(local_keys, hdr)
            sessions[sender]          = ratchet_init_receiver(sk, local_keys.spk)
            peer_signing_keys[sender] = hdr.ik_sign_pub

        if sender not in sessions:
            push_event("error", message=f"No session with {sender} — expected X3DH init")
            return

        r_hdr = RatchetHeader.from_dict(payload["header"])
        ct    = b64dec(payload["ct"])
        plain = ratchet_decrypt(sessions[sender], r_hdr, ct)

        if sender not in peer_signing_keys:
            push_event(
                "security_error",
                sender=sender,
                message="No signing key on file — message rejected",
            )
            return

        sig  = b64dec(payload["sig"])
        ts   = payload.get("ts")
        blob = json.dumps(
            {"from": sender, "to": my_username, "ts": ts, "msg": plain.decode()}
        ).encode()
        verify_message_signature(peer_signing_keys[sender], blob, sig)

        push_event(
            "message",
            sender=sender,
            text=plain.decode(),
            ts=ts or int(time.time()),
        )

    except ValueError as exc:
        push_event("security_error", sender=sender, message=str(exc))
    except Exception as exc:
        push_event("error", message=f"Error processing message from {sender}: {exc}")


async def _replenish_opks() -> None:
    existing_ids = {oid for oid, _ in local_keys.opks}
    next_id = max(existing_ids, default=0) + 1
    needed  = NUM_OPKS - len(local_keys.opks)
    if needed <= 0:
        return

    new_opks = generate_opks(next_id, needed)
    local_keys.opks.extend(new_opks)
    try:
        save_keystore(local_keys, _keystore_path, _keystore_pw)
    except OSError as exc:
        log.warning("Could not persist replenished OPKs: %s", exc)

    upload = [
        {"id": oid, "pub": b64enc(xpub_bytes(k.public_key()))}
        for oid, k in new_opks
    ]
    await _send_raw(encode(mk_upload_opks(upload)))


async def _send_encrypted(recipient: str, plaintext: str) -> None:
    """Establish a session if needed, then encrypt and send a message."""
    if recipient not in sessions:
        loop = asyncio.get_running_loop()
        fut  = loop.create_future()
        pending_key_fetches[recipient] = fut
        await _send_raw(encode(mk_fetch_keys(recipient)))
        try:
            bundle_dict = await asyncio.wait_for(fut, timeout=5.0)
        except asyncio.TimeoutError:
            push_event("error", message=f"Timed out fetching keys for '{recipient}'")
            return
        if not bundle_dict:
            push_event("error", message=f"No key bundle found for '{recipient}'")
            return

        peer           = public_bundle_from_dict(bundle_dict)
        sk, x3dh_hdr   = x3dh_send(local_keys, peer)
        sessions[recipient]          = ratchet_init_sender(sk, peer.spk)
        pending_x3dh_hdrs[recipient] = x3dh_hdr

    try:
        r_hdr, ct = ratchet_encrypt(sessions[recipient], plaintext.encode())
    except Exception as exc:
        push_event("error", message=f"Encryption failed: {exc}")
        return

    ts   = int(time.time())
    blob = json.dumps(
        {"from": my_username, "to": recipient, "ts": ts, "msg": plaintext}
    ).encode()
    sig  = sign_message(local_keys.ik_sign, blob)

    data: dict = {
        "header": r_hdr.to_dict(),
        "ct":     b64enc(ct),
        "sig":    b64enc(sig),
        "ts":     ts,
    }
    if recipient in pending_x3dh_hdrs:
        data["x3dh"] = pending_x3dh_hdrs.pop(recipient).to_dict()

    await _send_raw(encode(mk_send(recipient, json.dumps(data))))

    # Echo the sent message back so the UI can display it immediately.
    push_event(
        "message",
        sender=my_username,
        recipient=recipient,
        text=plaintext,
        ts=ts,
        sent=True,
    )


async def _receive_loop(reader: asyncio.StreamReader) -> None:
    buf = bytearray()
    try:
        while True:
            chunk = await reader.read(4096)
            if not chunk:
                push_event("disconnected")
                return
            buf.extend(chunk)
            while True:
                msg, buf = decode_from_buffer(buf)
                if msg is None:
                    break
                await _handle_server_message(msg)
    except (ConnectionResetError, asyncio.IncompleteReadError):
        push_event("disconnected")
    except Exception as exc:
        log.exception("Receive loop error: %s", exc)
        push_event("error", message=f"Connection error: {exc}")


async def _tcp_connect(host: str, port: int, username: str) -> None:
    global _writer

    ctx = ssl.create_default_context()
    ca  = Path(__file__).parent / "certs" / "ca.crt"
    if ca.exists():
        ctx.load_verify_locations(str(ca))
    else:
        # Development fallback — no CA cert present
        ctx.check_hostname = False
        ctx.verify_mode    = ssl.CERT_NONE

    reader, writer = await asyncio.open_connection(host, port, ssl=ctx)
    _writer = writer
    push_event("tcp_connected")

    asyncio.create_task(_receive_loop(reader))

    # Register immediately after connecting
    writer.write(encode(mk_register(username)))
    await writer.drain()

# ─── HTTP handler ─────────────────────────────────────────────────────────────

class Handler(BaseHTTPRequestHandler):
    """Minimal HTTP handler: serves the SPA, exposes a small REST API,
    and keeps a persistent SSE connection open for push events."""

    def log_message(self, *_) -> None:
        pass  # silence access log — use the Python logger instead

    # ── helpers ──────────────────────────────────────────────────────────────

    def _json(self, data: dict, status: int = 200) -> None:
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self) -> dict:
        n = int(self.headers.get("Content-Length", 0))
        return json.loads(self.rfile.read(n)) if n else {}

    # ── routing ──────────────────────────────────────────────────────────────

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self) -> None:
        if self.path in ("/", "/index.html"):
            body = (STATIC_DIR / "index.html").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        elif self.path == "/api/events":
            self._sse()

        elif self.path == "/api/status":
            self._json({
                "connected":   _writer is not None,
                "username":    my_username,
                "fingerprint": fingerprint(edpub_bytes(local_keys.ik_sign.public_key())) if local_keys else None,
                "users":       _connected_users,
            })

        else:
            self.send_error(404)

    def do_POST(self) -> None:
        body = self._read_body()

        if self.path == "/api/connect":
            self._connect(body)

        elif self.path == "/api/send":
            recipient = body.get("recipient", "").strip()
            text      = body.get("text", "").strip()
            if not recipient or not text:
                return self._json({"ok": False, "error": "recipient and text required"}, 400)
            if _writer is None:
                return self._json({"ok": False, "error": "Not connected to server"}, 400)
            try:
                asyncio.run_coroutine_threadsafe(
                    _send_encrypted(recipient, text), _loop
                ).result(timeout=10)
                self._json({"ok": True})
            except Exception as exc:
                self._json({"ok": False, "error": str(exc)}, 500)

        elif self.path == "/api/list":
            if _writer is None:
                return self._json({"ok": False, "error": "Not connected"}, 400)
            asyncio.run_coroutine_threadsafe(
                _send_raw(encode(mk_list())), _loop
            ).result(timeout=3)
            self._json({"ok": True})

        else:
            self.send_error(404)

    # ── SSE stream ───────────────────────────────────────────────────────────

    def _sse(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        try:
            while True:
                try:
                    ev   = _event_queue.get(timeout=20)
                    line = f"data: {json.dumps(ev)}\n\n"
                    self.wfile.write(line.encode())
                    self.wfile.flush()
                except queue.Empty:
                    # Heartbeat keeps the connection alive through proxies / browsers
                    self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass

    # ── connect endpoint ─────────────────────────────────────────────────────

    def _connect(self, body: dict) -> None:
        global local_keys, my_username, _keystore_path, _keystore_pw

        username   = body.get("username", "").strip()
        passphrase = body.get("passphrase", "")
        host       = body.get("host", "localhost")
        port       = int(body.get("port", 8443))

        if not username:
            return self._json({"ok": False, "error": "Username is required"}, 400)
        if not passphrase:
            return self._json({"ok": False, "error": "Passphrase is required"}, 400)

        # Store keystore in ~/.securechat/ to avoid littering the project dir
        ks_dir  = Path.home() / ".securechat"
        ks_dir.mkdir(mode=0o700, exist_ok=True)
        ks_path = str(ks_dir / f"{username}.ks")

        try:
            p = Path(ks_path)
            if p.exists():
                local_keys = load_keystore(ks_path, passphrase)
            else:
                local_keys     = generate_local_keys()
                save_keystore(local_keys, ks_path, passphrase)
            _keystore_path = ks_path
            _keystore_pw   = passphrase
        except ValueError as exc:
            return self._json({"ok": False, "error": str(exc)}, 401)

        my_username = username

        try:
            asyncio.run_coroutine_threadsafe(
                _tcp_connect(host, port, username), _loop
            ).result(timeout=10)
            self._json({"ok": True})
        except Exception as exc:
            self._json({"ok": False, "error": str(exc)}, 500)

# ─── entry point ──────────────────────────────────────────────────────────────

def _run_asyncio(loop: asyncio.AbstractEventLoop) -> None:
    asyncio.set_event_loop(loop)
    loop.run_forever()


def main() -> None:
    global _loop

    ap = argparse.ArgumentParser(description="SecureChat web frontend")
    ap.add_argument("--host",     default="localhost", help="Chat server host")
    ap.add_argument("--port",     type=int, default=8443, help="Chat server port")
    ap.add_argument("--web-port", type=int, default=8080, help="Local HTTP port")
    args = ap.parse_args()

    _loop = asyncio.new_event_loop()
    threading.Thread(target=_run_asyncio, args=(_loop,), daemon=True).start()

    STATIC_DIR.mkdir(exist_ok=True)

    print(f"\n  SecureChat  →  http://localhost:{args.web_port}")
    print(f"  Chat server →  {args.host}:{args.port}\n")

    httpd = ThreadingHTTPServer(("localhost", args.web_port), Handler)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
        _loop.call_soon_threadsafe(_loop.stop)


if __name__ == "__main__":
    main()
