"""
client.py — CLI client for the secure messaging system.

Usage:
  python client.py [--host HOST] [--port PORT]

Commands (once connected):
  /register <username>     — register with the server
  /msg <user> <text>       — send an end-to-end encrypted message
  /list                    — list connected users
  /quit                    — disconnect and exit
  /help                    — show this list

End-to-end encryption

  X3DH (Extended Triple Diffie-Hellman) establishes a shared secret with a
  recipient using only their public keys — the server never learns it.

  Double Ratchet derives a fresh encryption key for every single message,
  giving both forward secrecy (past messages stay safe if a key leaks) and
  break-in recovery (future messages heal after a compromise).

  The server relays opaque ciphertext; it cannot read any message content.
"""

import asyncio
import argparse
import ssl
import sys
import json
import logging
import getpass
import time
from pathlib import Path

from protocol import (
    encode, decode_from_buffer,
    MSG_REGISTERED, MSG_DELIVER, MSG_ERROR, MSG_USERS,
    MSG_KEYS_OK, MSG_KEY_BUNDLE, MSG_NEED_OPKS,
    mk_register, mk_send, mk_list, mk_upload_keys, mk_upload_opks, mk_fetch_keys,
)
from crypto import (
    LocalKeyBundle, RatchetState, RatchetHeader, X3DHHeader,
    generate_local_keys, generate_opks, local_keys_to_upload, public_bundle_from_dict,
    x3dh_send, x3dh_receive,
    ratchet_init_sender, ratchet_init_receiver,
    ratchet_encrypt, ratchet_decrypt,
    sign_message, verify_message_signature,
    fingerprint, xpub_bytes, xpub_from_bytes, b64enc, b64dec,
    edpub_bytes,
    save_keystore, load_keystore,
    NUM_OPKS,
)

logging.basicConfig(
    level=logging.WARNING,
    format="%(asctime)s [CLIENT] %(levelname)s %(message)s",
)

HELP_TEXT = """
Commands:
  /register <username>        — register your username with the server
  /msg <user> <text>          — send an end-to-end encrypted message to <user>
  /list                       — list connected users
  /fingerprint                — show your own key fingerprint
  /fingerprint <user>         — show a peer's key fingerprint (for out-of-band verification)
  /help                       — show this message
  /quit                       — exit
"""

# Per-process E2E state

# Loaded from the encrypted key store in _setup_keystore() before the event loop.
local_keys: LocalKeyBundle = None  # type: ignore[assignment]

# Cached so _replenish_opks() can re-save the key store after generating new OPKs.
_keystore_path: str = ""
_keystore_pw:   str = ""

# Our own registered username — set when the server confirms registration.
# Used to bind outgoing message signatures to a specific sender+recipient pair.
my_username: str = ""
_pending_username: str = ""   # holds the name the user typed until the server confirms it

# Active Double Ratchet sessions, keyed by the other party's username
sessions: dict[str, RatchetState] = {}

# X3DHHeaders waiting to be included in the first encrypted message.
# Populated by send_encrypted() when a new session is created; consumed on send.
pending_x3dh_hdrs: dict[str, X3DHHeader] = {}

# Futures resolved by receive_loop when MSG_KEY_BUNDLE arrives
pending_key_fetches: dict[str, "asyncio.Future[dict]"] = {}

# Ed25519 public keys used to verify incoming message signatures.
# Populated when we fetch a peer's key bundle (outgoing first contact)
# or receive their X3DH init message (incoming first contact).
peer_signing_keys: dict[str, bytes] = {}


# Receive loop 

async def receive_loop(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    stop_event: asyncio.Event,
):
    """Continuously read messages from the server and act on them."""
    buf = bytearray()
    try:
        while not stop_event.is_set():
            chunk = await reader.read(4096)
            if not chunk:
                print("\n[Server closed the connection]")
                stop_event.set()
                break
            buf.extend(chunk)

            while True:
                msg, buf = decode_from_buffer(buf)
                if msg is None:
                    break
                await handle_server_message(msg, writer)

    except asyncio.CancelledError:
        pass
    except Exception as exc:
        print(f"\n[Receive error: {exc}]")
        stop_event.set()


async def handle_server_message(msg: dict, writer: asyncio.StreamWriter):
    mtype = msg.get("type")

    if mtype == MSG_REGISTERED:
        if msg.get("ok"):
            global my_username
            my_username = _pending_username
            print("Registered successfully")
            # Immediately upload our public key bundle so others can reach us
            writer.write(encode(mk_upload_keys(local_keys_to_upload(local_keys))))
            await writer.drain()
        else:
            print(f"Registration failed: {msg.get('reason', 'unknown')}")

    elif mtype == MSG_KEYS_OK:
        pass   # key bundle upload acknowledged, nothing to print

    elif mtype == MSG_KEY_BUNDLE:
        # Resolve a pending key-fetch future in send_encrypted()
        username = msg.get("username")
        fut = pending_key_fetches.pop(username, None)
        if fut and not fut.done():
            fut.set_result(msg.get("bundle"))

    elif mtype == MSG_DELIVER:
        sender  = msg.get("sender", "?")
        content = msg.get("content", "")
        _decrypt_and_print(sender, content)

    elif mtype == MSG_USERS:
        users = msg.get("users", [])
        if users:
            print("[Online users]: " + ", ".join(users))
        else:
            print("[No users currently online]")

    elif mtype == MSG_NEED_OPKS:
        await _replenish_opks(writer)

    elif mtype == MSG_ERROR:
        print(f"[Server error]: {msg.get('reason', 'unknown')}")

    else:
        print(f"[Unknown message type]: {msg}")


async def _replenish_opks(writer: asyncio.StreamWriter) -> None:
    """
    Generate fresh OPKs to bring the server supply back up to NUM_OPKS,
    persist them to the key store, then upload the public halves.

    Called automatically when the server sends MSG_NEED_OPKS.
    The passphrase is cached at startup so we can re-encrypt the key store
    without prompting the user mid-session.
    """
    existing_ids = {oid for oid, _ in local_keys.opks}
    next_id      = max(existing_ids, default=0) + 1
    needed       = NUM_OPKS - len(local_keys.opks)
    if needed <= 0:
        return

    new_opks = generate_opks(next_id, needed)
    local_keys.opks.extend(new_opks)

    try:
        save_keystore(local_keys, _keystore_path, _keystore_pw)
    except OSError as exc:
        print(f"\n[Key store]: Warning — could not persist new OPKs: {exc}")

    upload = [
        {"id": oid, "pub": b64enc(xpub_bytes(k.public_key()))}
        for oid, k in new_opks
    ]
    writer.write(encode(mk_upload_opks(upload)))
    await writer.drain()


def _show_fingerprint(username: str | None) -> None:
    """
    Print the Ed25519 fingerprint for ourselves or a known peer.

    Users should compare fingerprints out-of-band (phone call, in person)
    to confirm they share the same key — detecting any MITM on key distribution.
    """
    if username is None:
        pub   = edpub_bytes(local_keys.ik_sign.public_key())
        label = "Your fingerprint"
    elif username in peer_signing_keys:
        pub   = peer_signing_keys[username]
        label = f"{username}'s fingerprint"
    else:
        print(f"[No fingerprint]: No signing key on file for '{username}'.")
        print(f"  Send or receive a message with '{username}' first.")
        return
    print(f"  {label}: {fingerprint(pub)}")


def _decrypt_and_print(sender: str, raw_content: str) -> None:
    """Decrypt an incoming message and print it, establishing a session if needed."""
    try:
        payload = json.loads(raw_content)
    except (json.JSONDecodeError, TypeError):
        print(f"\n  {sender}: [malformed payload — not JSON]")
        return

    try:
        if "x3dh" in payload:
            # First message from this sender: complete the X3DH handshake
            # and store their signing key for all future signature checks.
            x3dh_hdr = X3DHHeader.from_dict(payload["x3dh"])
            sk        = x3dh_receive(local_keys, x3dh_hdr)
            sessions[sender]            = ratchet_init_receiver(sk, local_keys.spk)
            peer_signing_keys[sender]   = x3dh_hdr.ik_sign_pub

        if sender not in sessions:
            print(f"\n  {sender}: [no session — expected an X3DH init message first]")
            return

        state  = sessions[sender]
        r_hdr  = RatchetHeader.from_dict(payload["header"])
        ct     = b64dec(payload["ct"])
        plain  = ratchet_decrypt(state, r_hdr, ct)

        # Reject the message entirely if we have no signing key on file.
        # Showing unverified messages would silently break non-repudiation.
        if sender not in peer_signing_keys:
            print(f"\n  [SECURITY]: Rejected message from '{sender}' — no signing key on file")
            return

        # Reconstruct the same blob the sender signed: from + to + ts + plaintext.
        # This binds the signature to both parties and a point in time, preventing
        # a recorded (plaintext, sig) pair being replayed in a different session.
        sig = b64dec(payload["sig"])
        ts  = payload.get("ts")
        signed_blob = json.dumps(
            {"from": sender, "to": my_username, "ts": ts, "msg": plain.decode()}
        ).encode()
        verify_message_signature(peer_signing_keys[sender], signed_blob, sig)
        print(f"\n  {sender}: {plain.decode()}")


    except ValueError as exc:
        # Catches both decryption errors and signature failures
        print(f"\n  [SECURITY]: Message from '{sender}' rejected: {exc}")
    except Exception as exc:
        print(f"\n  {sender}: [error: {exc}]")


# Send helper 

async def send_encrypted(
    writer: asyncio.StreamWriter, recipient: str, plaintext: str
) -> None:
    """
    Encrypt plaintext for recipient and send it.

    On first contact, fetches the recipient's public key bundle from the server,
    runs X3DH to derive a shared secret, and bootstraps the Double Ratchet.
    Every subsequent message advances the ratchet for a fresh key.
    """
    # Session setup (first message only) 
    if recipient not in sessions:
        loop = asyncio.get_running_loop()
        fut  = loop.create_future()
        pending_key_fetches[recipient] = fut

        writer.write(encode(mk_fetch_keys(recipient)))
        await writer.drain()

        try:
            bundle_dict = await asyncio.wait_for(fut, timeout=5.0)
        except asyncio.TimeoutError:
            pending_key_fetches.pop(recipient, None)
            print(f"[Error]: Key bundle fetch timed out for '{recipient}'")
            return

        try:
            their_bundle              = public_bundle_from_dict(bundle_dict)
            sk, x3dh_hdr              = x3dh_send(local_keys, their_bundle)
            sessions[recipient]       = ratchet_init_sender(
                sk, xpub_from_bytes(their_bundle.spk_pub)
            )
            pending_x3dh_hdrs[recipient]  = x3dh_hdr
            peer_signing_keys[recipient]  = their_bundle.ik_sign_pub
        except Exception as exc:
            print(f"[Error]: Could not establish session with '{recipient}': {exc}")
            return

    # Encrypt with the Double Ratchet
    state = sessions[recipient]
    plain_bytes = plaintext.encode()
    try:
        r_hdr, ct = ratchet_encrypt(state, plain_bytes)
    except Exception as exc:
        print(f"[Error]: Encryption failed: {exc}")
        return

    # Sign a blob that binds sender, recipient, timestamp, and plaintext.
    # The receiver reconstructs this exact blob to verify — a valid signature
    # therefore proves both who sent the message and who it was intended for.
    ts = int(time.time())
    signed_blob = json.dumps(
        {"from": my_username, "to": recipient, "ts": ts, "msg": plaintext}
    ).encode()
    sig = sign_message(local_keys.ik_sign, signed_blob)
    payload: dict = {
        "header": r_hdr.to_dict(),
        "ct":     b64enc(ct),
        "sig":    b64enc(sig),
        "ts":     ts,
    }

    # Include the X3DH header only in the very first message of a session
    if recipient in pending_x3dh_hdrs:
        payload["x3dh"] = pending_x3dh_hdrs.pop(recipient).to_dict()

    writer.write(encode(mk_send(recipient, json.dumps(payload))))
    await writer.drain()


# Input loop 

async def input_loop(writer: asyncio.StreamWriter, stop_event: asyncio.Event):
    """Read commands from stdin and drive the client."""
    loop = asyncio.get_running_loop()
    print(HELP_TEXT)

    while not stop_event.is_set():
        try:
            line = await loop.run_in_executor(None, sys.stdin.readline)
        except (EOFError, KeyboardInterrupt):
            break

        line = line.strip()
        if not line:
            continue

        if line.startswith("/quit"):
            break

        elif line.startswith("/help"):
            print(HELP_TEXT)

        elif line.startswith("/register "):
            username = line[len("/register "):].strip()
            global _pending_username
            _pending_username = username
            writer.write(encode(mk_register(username)))
            await writer.drain()

        elif line.startswith("/msg "):
            parts = line[len("/msg "):].split(" ", 1)
            if len(parts) < 2:
                print("[Usage]: /msg <username> <message>")
            else:
                recipient, content = parts
                await send_encrypted(writer, recipient, content)

        elif line.startswith("/list"):
            writer.write(encode(mk_list()))
            await writer.drain()

        elif line.startswith("/fingerprint"):
            target = line[len("/fingerprint"):].strip() or None
            _show_fingerprint(target)

        else:
            print(f"[Unknown command]: {line!r}  — type /help for commands")

    stop_event.set()
    try:
        writer.close()
        await writer.wait_closed()
    except Exception:
        pass


# Key store setup 

def _setup_keystore(keyfile: str) -> bool:
    """
    Load an existing encrypted key store or create a new one.

    First run  — generates fresh key material, prompts for a new passphrase
                 (with confirmation), and saves the encrypted file.
    Later runs — prompts for the passphrase and decrypts the existing file.
                 Three wrong attempts → exit.

    Returns True on success, False on failure (caller should sys.exit).
    """
    global local_keys, _keystore_path, _keystore_pw
    path = Path(keyfile)

    if path.exists():
        # Unlock existing key store
        print(f"[Key store]: {path}")
        for attempt in range(3):
            try:
                pw = getpass.getpass("Passphrase: ")
            except (KeyboardInterrupt, EOFError):
                print()
                return False
            try:
                local_keys    = load_keystore(str(path), pw)
                _keystore_path = str(path)
                _keystore_pw   = pw
                print("[Key store]: Unlocked.\n")
                return True
            except ValueError as exc:
                remaining = 2 - attempt
                if remaining:
                    print(f"[Key store]: {exc}. {remaining} attempt(s) left.")
                else:
                    print(f"[Key store]: {exc}. No attempts left.")
        return False

    else:
        # Create and save new key store 
        print(f"[Key store]: No key store found at {path}.")
        print("[Key store]: Generating new identity keys...")
        print()

        while True:
            try:
                pw      = getpass.getpass("Choose a passphrase to protect your keys: ")
                confirm = getpass.getpass("Confirm passphrase: ")
            except (KeyboardInterrupt, EOFError):
                print()
                return False

            if not pw:
                print("[Key store]: Passphrase cannot be empty. Try again.")
                continue
            if pw != confirm:
                print("[Key store]: Passphrases do not match. Try again.")
                continue
            break

        local_keys     = generate_local_keys()
        _keystore_path = str(path)
        _keystore_pw   = pw
        try:
            save_keystore(local_keys, str(path), pw)
        except OSError as exc:
            print(f"[Key store]: Could not save key store: {exc}")
            return False

        print(f"[Key store]: Keys saved to {path}  (permissions: 600)\n")
        return True


# Entry point 

def _build_ssl_context(ca_cert: str) -> ssl.SSLContext:
    """
    Build a TLS 1.2+ client context that trusts only our own CA.

    Using a private CA (rather than the system trust store) means only
    our server's certificate will be accepted.  Any MITM presenting a
    certificate signed by a different CA — even a publicly trusted one —
    will be rejected before a single byte of application data is sent.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_verify_locations(ca_cert)
    ctx.verify_mode  = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    return ctx


async def main(host: str, port: int, ssl_ctx: ssl.SSLContext, server_hostname: str):
    print(f"[Connecting to {host}:{port} ...]")
    try:
        reader, writer = await asyncio.open_connection(
            host, port, ssl=ssl_ctx, server_hostname=server_hostname
        )
    except ConnectionRefusedError:
        print(f"[Error]: Could not connect to {host}:{port}. Is the server running?")
        return
    except ssl.SSLCertVerificationError as exc:
        print(f"[TLS Error]: Server certificate rejected — {exc}")
        print("[TLS Error]: Possible MITM or wrong --ca-cert / --server-hostname.")
        return

    print("[Connected]  (TLS + E2E encrypted — X3DH + Double Ratchet)\n")

    stop_event = asyncio.Event()
    recv_task  = asyncio.create_task(receive_loop(reader, writer, stop_event))

    await input_loop(writer, stop_event)

    recv_task.cancel()
    try:
        await recv_task
    except asyncio.CancelledError:
        pass

    print("[Disconnected]")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SecureChat client")
    parser.add_argument("--host",    default="127.0.0.1")
    parser.add_argument("--port",    default=9999, type=int)
    parser.add_argument(
        "--keyfile",
        default="keystore.enc",
        metavar="FILE",
        help="path to the encrypted key store (default: keystore.enc)",
    )
    parser.add_argument(
        "--ca-cert",
        default="certs/ca.crt",
        metavar="FILE",
        help="CA certificate used to verify the server (default: certs/ca.crt)",
    )
    parser.add_argument(
        "--server-hostname",
        default="localhost",
        metavar="NAME",
        help="hostname to verify in the server's TLS certificate (default: localhost)",
    )
    args = parser.parse_args()

    if not Path(args.ca_cert).exists():
        print(f"[Error]: CA certificate not found: {args.ca_cert}  — run gen_certs.py first")
        sys.exit(1)

    if not _setup_keystore(args.keyfile):
        sys.exit(1)

    ssl_ctx = _build_ssl_context(args.ca_cert)
    asyncio.run(main(args.host, args.port, ssl_ctx, args.server_hostname))
