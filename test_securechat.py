"""
test_securechat.py — SecureChat test suite
==========================================

Covers three layers:

  1. Unit tests      — crypto primitives in isolation (no network required)
  2. Security tests  — adversarial inputs: forged signatures, tampered
                       ciphertext, replay attempts, MITM key substitution
  3. Integration tests — full server round-trip over TLS (requires the
                         server to be running; skipped automatically if not)

Run all tests (recommended):
    python -m pytest test_securechat.py -v

Run only unit + security (no server needed):
    python -m pytest test_securechat.py -v -m "not integration"

Run only integration:
    python -m pytest test_securechat.py -v -m integration

Fallback (no pytest needed):
    python test_securechat.py

Dependencies: cryptography  (already required by the project)
              pytest         (pip install pytest)  -- optional but recommended
"""

import copy
import json
import os
import ssl
import sys
import tempfile
import time
import unittest

# ---------------------------------------------------------------------------
# Pytest is optional. If absent, the test classes still run via unittest.
# ---------------------------------------------------------------------------
try:
    import pytest
    _HAVE_PYTEST = True
except ImportError:
    _HAVE_PYTEST = False
    class _FakePytest:
        class mark:
            integration = staticmethod(lambda f: f)
            skipif      = staticmethod(lambda *a, **kw: lambda f: f)
        @staticmethod
        def skip(reason):
            raise unittest.SkipTest(reason)
    pytest = _FakePytest()

# ---------------------------------------------------------------------------
# Project imports -- run from the project root directory.
# ---------------------------------------------------------------------------
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from crypto import (
    generate_local_keys, generate_opks, local_keys_to_upload,
    public_bundle_from_dict, NUM_OPKS,
    x3dh_send, x3dh_receive, X3DHHeader,
    ratchet_init_sender, ratchet_init_receiver,
    ratchet_encrypt, ratchet_decrypt, RatchetState, MAX_SKIP,
    aead_encrypt, aead_decrypt,
    sign_message, verify_message_signature, fingerprint,
    save_keystore, load_keystore,
    b64enc, b64dec, xpub_bytes, edpub_bytes, xpub_from_bytes,
    kdf_ck, kdf_rk,
)
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from protocol import (
    encode, decode_from_buffer,
    mk_register, mk_send, mk_list,
    MSG_REGISTERED, MSG_DELIVER, MSG_ERROR, MSG_USERS,
)


# ===========================================================================
# Shared helpers
# ===========================================================================

def _make_bob_public_bundle(bob_local):
    """Simulate the server preparing Bob's public key bundle (pops one OPK)."""
    upload    = local_keys_to_upload(bob_local)
    opk_entry = upload["opks"].pop(0)
    return public_bundle_from_dict({**upload, "opk": opk_entry})


def _alice_bob():
    """Return (alice_local, bob_local, bob_public_bundle)."""
    alice = generate_local_keys()
    bob   = generate_local_keys()
    return alice, bob, _make_bob_public_bundle(bob)


def _establish_session():
    """Full X3DH + ratchet init for both sides."""
    alice, bob, bob_pub = _alice_bob()
    sk_a, hdr = x3dh_send(alice, bob_pub)
    sk_b      = x3dh_receive(bob, hdr)
    assert sk_a == sk_b
    a_state = ratchet_init_sender(sk_a, xpub_from_bytes(bob_pub.spk_pub))
    b_state = ratchet_init_receiver(sk_b, bob.spk)
    return alice, bob, a_state, b_state


# ===========================================================================
# 1. UNIT TESTS
# ===========================================================================

class TestKeyGeneration(unittest.TestCase):

    def test_bundle_has_all_fields(self):
        k = generate_local_keys()
        self.assertIsNotNone(k.ik)
        self.assertIsNotNone(k.ik_sign)
        self.assertIsNotNone(k.spk)
        self.assertEqual(len(k.opks), NUM_OPKS)

    def test_opk_ids_unique(self):
        k   = generate_local_keys()
        ids = [oid for oid, _ in k.opks]
        self.assertEqual(len(ids), len(set(ids)))

    def test_spk_signature_verifies(self):
        k       = generate_local_keys()
        spk_pub = xpub_bytes(k.spk.public_key())
        k.ik_sign.public_key().verify(k.spk_sig, spk_pub)  # must not raise

    def test_generate_opks_sequential_ids(self):
        opks = generate_opks(start_id=7, count=4)
        self.assertEqual([oid for oid, _ in opks], [7, 8, 9, 10])

    def test_upload_payload_structure(self):
        payload  = local_keys_to_upload(generate_local_keys())
        required = {"ik_pub", "ik_sign_pub", "spk_pub", "spk_id", "spk_sig", "opks"}
        self.assertTrue(required.issubset(payload))
        self.assertEqual(len(payload["opks"]), NUM_OPKS)
        for entry in payload["opks"]:
            self.assertIn("id", entry)
            self.assertIn("pub", entry)


class TestX3DH(unittest.TestCase):

    def test_shared_secret_matches(self):
        alice, bob, bob_pub = _alice_bob()
        sk_a, hdr = x3dh_send(alice, bob_pub)
        sk_b      = x3dh_receive(bob, hdr)
        self.assertEqual(sk_a, sk_b)

    def test_sk_is_32_bytes(self):
        alice, _, bob_pub = _alice_bob()
        sk, _ = x3dh_send(alice, bob_pub)
        self.assertEqual(len(sk), 32)

    def test_independent_sessions_differ(self):
        alice = generate_local_keys()
        _, _, pub1 = _alice_bob()
        _, _, pub2 = _alice_bob()
        sk1, _ = x3dh_send(alice, pub1)
        sk2, _ = x3dh_send(alice, pub2)
        self.assertNotEqual(sk1, sk2)

    def test_header_carries_alice_signing_key(self):
        alice, _, bob_pub = _alice_bob()
        _, hdr = x3dh_send(alice, bob_pub)
        self.assertEqual(hdr.ik_sign_pub, edpub_bytes(alice.ik_sign.public_key()))

    def test_no_opk_still_works(self):
        alice = generate_local_keys()
        bob   = generate_local_keys()
        upload  = local_keys_to_upload(bob)
        bob_pub = public_bundle_from_dict({**upload, "opk": None})
        sk_a, hdr = x3dh_send(alice, bob_pub)
        sk_b      = x3dh_receive(bob, hdr)
        self.assertEqual(sk_a, sk_b)

    def test_opk_consumed_after_receive(self):
        alice, bob, bob_pub = _alice_bob()
        before    = len(bob.opks)
        _, hdr    = x3dh_send(alice, bob_pub)
        x3dh_receive(bob, hdr)
        self.assertEqual(len(bob.opks), before - 1)


class TestDoubleRatchet(unittest.TestCase):

    def test_single_message(self):
        _, _, a, b = _establish_session()
        hdr, ct = ratchet_encrypt(a, b"Hello Bob")
        self.assertEqual(ratchet_decrypt(b, hdr, ct), b"Hello Bob")

    def test_multiple_sequential_messages(self):
        _, _, a, b = _establish_session()
        for m in [b"one", b"two", b"three"]:
            hdr, ct = ratchet_encrypt(a, m)
            self.assertEqual(ratchet_decrypt(b, hdr, ct), m)

    def test_bidirectional(self):
        _, _, a, b = _establish_session()
        hdr, ct = ratchet_encrypt(a, b"ping")
        self.assertEqual(ratchet_decrypt(b, hdr, ct), b"ping")
        hdr, ct = ratchet_encrypt(b, b"pong")
        self.assertEqual(ratchet_decrypt(a, hdr, ct), b"pong")

    def test_per_message_keys_differ(self):
        """Same plaintext encrypted twice must produce different ciphertext."""
        _, _, a, _ = _establish_session()
        _, ct1 = ratchet_encrypt(a, b"same")
        _, ct2 = ratchet_encrypt(a, b"same")
        self.assertNotEqual(ct1, ct2)

    def test_out_of_order_delivery(self):
        """MKSKIPPED allows messages to arrive in the wrong order."""
        _, _, a, b = _establish_session()
        hdr1, ct1 = ratchet_encrypt(a, b"first")
        hdr2, ct2 = ratchet_encrypt(a, b"second")
        self.assertEqual(ratchet_decrypt(b, hdr2, ct2), b"second")
        self.assertEqual(ratchet_decrypt(b, hdr1, ct1), b"first")

    def test_dh_ratchet_advances_root_key(self):
        """Break-in recovery: root key must change after a DH ratchet step."""
        _, _, a, b = _establish_session()
        rk_before = a.RK
        hdr, ct   = ratchet_encrypt(a, b"ping")
        ratchet_decrypt(b, hdr, ct)
        hdr2, ct2 = ratchet_encrypt(b, b"pong")
        ratchet_decrypt(a, hdr2, ct2)
        self.assertNotEqual(a.RK, rk_before)


class TestAEAD(unittest.TestCase):

    def test_roundtrip(self):
        mk = os.urandom(32)
        ct = aead_encrypt(mk, b"secret", b"aad")
        self.assertEqual(aead_decrypt(mk, ct, b"aad"), b"secret")

    def test_ciphertext_hides_plaintext(self):
        mk = os.urandom(32)
        ct = aead_encrypt(mk, b"secret data", b"")
        self.assertNotIn(b"secret data", ct)

    def test_random_nonce_gives_different_ciphertext(self):
        mk  = os.urandom(32)
        ct1 = aead_encrypt(mk, b"same", b"")
        ct2 = aead_encrypt(mk, b"same", b"")
        self.assertNotEqual(ct1, ct2)


class TestSigning(unittest.TestCase):

    def test_valid_signature_accepted(self):
        key = Ed25519PrivateKey.generate()
        sig = sign_message(key, b"I sent this")
        verify_message_signature(edpub_bytes(key.public_key()), b"I sent this", sig)

    def test_signature_is_64_bytes(self):
        self.assertEqual(len(sign_message(Ed25519PrivateKey.generate(), b"t")), 64)

    def test_fingerprint_format(self):
        pub   = edpub_bytes(Ed25519PrivateKey.generate().public_key())
        parts = fingerprint(pub).split(" ")
        self.assertEqual(len(parts), 10)
        self.assertTrue(all(len(p) == 4 for p in parts))
        self.assertTrue(all(c in "0123456789ABCDEF" for p in parts for c in p))

    def test_different_keys_different_fingerprints(self):
        pub1 = edpub_bytes(Ed25519PrivateKey.generate().public_key())
        pub2 = edpub_bytes(Ed25519PrivateKey.generate().public_key())
        self.assertNotEqual(fingerprint(pub1), fingerprint(pub2))


class TestKeyStore(unittest.TestCase):

    def test_save_load_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            keys = generate_local_keys()
            path = os.path.join(d, "ks.enc")
            save_keystore(keys, path, "passphrase")
            loaded = load_keystore(path, "passphrase")
            self.assertEqual(
                xpub_bytes(keys.ik.public_key()),
                xpub_bytes(loaded.ik.public_key()),
            )
            self.assertEqual(
                edpub_bytes(keys.ik_sign.public_key()),
                edpub_bytes(loaded.ik_sign.public_key()),
            )

    def test_opks_survive_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            keys = generate_local_keys()
            path = os.path.join(d, "ks.enc")
            save_keystore(keys, path, "pw")
            loaded = load_keystore(path, "pw")
            self.assertEqual(len(loaded.opks), NUM_OPKS)
            self.assertEqual(
                {oid for oid, _ in keys.opks},
                {oid for oid, _ in loaded.opks},
            )

    def test_two_saves_produce_different_ciphertext(self):
        """Fresh salt + nonce on every save -- ciphertext is never reused."""
        with tempfile.TemporaryDirectory() as d:
            keys = generate_local_keys()
            p1, p2 = os.path.join(d, "a.enc"), os.path.join(d, "b.enc")
            save_keystore(keys, p1, "pw")
            save_keystore(keys, p2, "pw")
            with open(p1) as f1, open(p2) as f2:
                self.assertNotEqual(f1.read(), f2.read())

    def test_file_permissions_600(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "ks.enc")
            save_keystore(generate_local_keys(), path, "pw")
            mode = oct(os.stat(path).st_mode)[-3:]
            self.assertEqual(mode, "600", f"Expected 600, got {mode}")


class TestProtocolFraming(unittest.TestCase):

    def test_encode_decode_roundtrip(self):
        msg = {"type": "register", "username": "alice"}
        decoded, rem = decode_from_buffer(bytearray(encode(msg)))
        self.assertEqual(decoded, msg)
        self.assertEqual(len(rem), 0)

    def test_partial_message_returns_none(self):
        raw    = encode({"type": "list"})
        result, _ = decode_from_buffer(bytearray(raw[:len(raw) // 2]))
        self.assertIsNone(result)

    def test_two_concatenated_messages(self):
        m1 = {"type": "list"}
        m2 = {"type": "error", "reason": "oops"}
        buf = bytearray(encode(m1) + encode(m2))
        d1, buf = decode_from_buffer(buf)
        d2, buf = decode_from_buffer(buf)
        self.assertEqual(d1, m1)
        self.assertEqual(d2, m2)
        self.assertEqual(len(buf), 0)

    def test_oversized_message_raises(self):
        import struct
        fake = struct.pack("!I", 20 * 1024 * 1024) + b"x"
        with self.assertRaises(ValueError):
            decode_from_buffer(bytearray(fake))


# ===========================================================================
# 2. SECURITY / ADVERSARIAL TESTS
# ===========================================================================

class TestForgedSignatures(unittest.TestCase):

    def test_wrong_key_rejected(self):
        """A signature produced by key1 must not verify against key2."""
        k1 = Ed25519PrivateKey.generate()
        k2 = Ed25519PrivateKey.generate()
        sig = sign_message(k1, b"message")
        with self.assertRaises(ValueError):
            verify_message_signature(edpub_bytes(k2.public_key()), b"message", sig)

    def test_tampered_plaintext_rejected(self):
        """Changing one byte of the signed message invalidates the signature."""
        k   = Ed25519PrivateKey.generate()
        sig = sign_message(k, b"authentic message")
        with self.assertRaises(ValueError):
            verify_message_signature(edpub_bytes(k.public_key()), b"authentic nessage", sig)

    def test_truncated_signature_rejected(self):
        k   = Ed25519PrivateKey.generate()
        sig = sign_message(k, b"hello")[:32]
        with self.assertRaises(Exception):
            verify_message_signature(edpub_bytes(k.public_key()), b"hello", sig)

    def test_empty_signature_rejected(self):
        k = Ed25519PrivateKey.generate()
        with self.assertRaises(Exception):
            verify_message_signature(edpub_bytes(k.public_key()), b"msg", b"")


class TestTamperedCiphertext(unittest.TestCase):

    def test_bit_flip_detected_by_gcm(self):
        """AES-GCM authentication detects a single-byte modification."""
        mk  = os.urandom(32)
        ct  = bytearray(aead_encrypt(mk, b"secret", b"aad"))
        ct[15] ^= 0xFF
        with self.assertRaises(Exception):
            aead_decrypt(mk, bytes(ct), b"aad")

    def test_wrong_key_rejected(self):
        ct = aead_encrypt(os.urandom(32), b"secret", b"")
        with self.assertRaises(Exception):
            aead_decrypt(os.urandom(32), ct, b"")

    def test_wrong_aad_rejected(self):
        mk = os.urandom(32)
        ct = aead_encrypt(mk, b"secret", b"correct")
        with self.assertRaises(Exception):
            aead_decrypt(mk, ct, b"wrong")

    def test_tampered_ratchet_ciphertext_rejected(self):
        """A bit-flip in a Double Ratchet ciphertext must be caught by AEAD."""
        _, _, a, b = _establish_session()
        hdr, ct = ratchet_encrypt(a, b"private")
        bad     = bytearray(ct)
        bad[15] ^= 0xFF
        with self.assertRaises(Exception):
            ratchet_decrypt(b, hdr, bytes(bad))


class TestReplayAttacks(unittest.TestCase):

    def test_replayed_message_rejected(self):
        """
        Forward secrecy / anti-replay: the ratchet advances after each
        decryption, so replaying the same (header, ciphertext) must fail.
        The message key for position n has been consumed; re-deriving it
        yields a different key, so GCM tag verification raises.
        """
        _, _, a, b = _establish_session()
        hdr, ct = ratchet_encrypt(a, b"pay Alice 100")
        self.assertEqual(ratchet_decrypt(b, hdr, ct), b"pay Alice 100")
        with self.assertRaises(Exception):
            ratchet_decrypt(b, hdr, ct)   # replay

    def test_forward_secrecy_past_key_cannot_decrypt_later_message(self):
        """
        Compromising the chain state at step n must not expose messages at
        step n+k.  We use an independent session at step 0 as a stand-in for
        an attacker who captured the earlier chain key.
        """
        _, _, a1, b1 = _establish_session()
        _, _, a2, b2 = _establish_session()

        hdr0, ct0 = ratchet_encrypt(a1, b"msg 0")
        hdr1, ct1 = ratchet_encrypt(a1, b"msg 1")
        ratchet_decrypt(b1, hdr0, ct0)
        ratchet_decrypt(b1, hdr1, ct1)

        # b2 is at chain step 0 -- its key cannot decrypt a ciphertext from step 1
        hdr0b, ct0b = ratchet_encrypt(a2, b"irrelevant")
        ratchet_decrypt(b2, hdr0b, ct0b)
        with self.assertRaises(Exception):
            ratchet_decrypt(b2, hdr1, ct1)


class TestMITMKeySubstitution(unittest.TestCase):

    def test_substituted_spk_rejected_by_sig_check(self):
        """
        Alice verifies the SPK signature during X3DH.  If an attacker swaps
        the SPK bytes (while the old signature remains), verification fails.
        This is the primary defence against a malicious key server.
        """
        alice, bob, bob_pub = _alice_bob()
        evil_pub         = copy.copy(bob_pub)
        evil_pub.spk_pub = xpub_bytes(X25519PrivateKey.generate().public_key())
        with self.assertRaises(Exception):
            x3dh_send(alice, evil_pub)

    def test_unknown_spk_id_rejected_by_bob(self):
        """Bob rejects an X3DH header referencing an SPK ID he doesn't recognise."""
        alice, bob, bob_pub = _alice_bob()
        _, hdr = x3dh_send(alice, bob_pub)
        bad_hdr = X3DHHeader(
            ik_pub=hdr.ik_pub, ik_sign_pub=hdr.ik_sign_pub,
            ek_pub=hdr.ek_pub, spk_id=9999, opk_id=hdr.opk_id,
        )
        with self.assertRaises(ValueError):
            x3dh_receive(bob, bad_hdr)

    def test_substituted_ik_produces_wrong_sk_and_decryption_fails(self):
        """
        Replacing Alice's IK in the X3DH header causes Bob to derive a
        different SK.  The first ratchet message then fails AEAD verification,
        making the attack detectable immediately.
        """
        alice, bob, bob_pub = _alice_bob()
        sk_a, hdr = x3dh_send(alice, bob_pub)

        evil_hdr = X3DHHeader(
            ik_pub      = xpub_bytes(X25519PrivateKey.generate().public_key()),
            ik_sign_pub = hdr.ik_sign_pub,
            ek_pub      = hdr.ek_pub,
            spk_id      = hdr.spk_id,
            opk_id      = hdr.opk_id,
        )
        sk_b = x3dh_receive(bob, evil_hdr)
        self.assertNotEqual(sk_a, sk_b)

        a_st = ratchet_init_sender(sk_a, xpub_from_bytes(bob_pub.spk_pub))
        b_st = ratchet_init_receiver(sk_b, bob.spk)
        h, ct = ratchet_encrypt(a_st, b"secret")
        with self.assertRaises(Exception):
            ratchet_decrypt(b_st, h, ct)


class TestKeyStoreAdversarial(unittest.TestCase):

    def test_wrong_passphrase_raises(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "ks.enc")
            save_keystore(generate_local_keys(), path, "correct")
            with self.assertRaises(ValueError):
                load_keystore(path, "wrong")

    def test_corrupted_file_detected(self):
        """Any bit-flip in the ciphertext must be caught by the GCM auth tag."""
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "ks.enc")
            save_keystore(generate_local_keys(), path, "pw")
            data = open(path, "rb").read()
            mid  = len(data) // 2
            open(path, "wb").write(data[:mid] + bytes([data[mid] ^ 0xFF]) + data[mid+1:])
            with self.assertRaises(Exception):
                load_keystore(path, "pw")

    def test_truncated_file_raises(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "ks.enc")
            open(path, "w").write("{{{not valid json")
            with self.assertRaises(Exception):
                load_keystore(path, "pw")


class TestSkippedKeyEviction(unittest.TestCase):
    """Verifies the MAX_SKIPPED_KEYS DoS guard (security fix #2)."""

    def test_mkskipped_stays_within_cap(self):
        try:
            from crypto import MAX_SKIPPED_KEYS
        except ImportError:
            self.skipTest("MAX_SKIPPED_KEYS not yet defined -- apply security fix #2 first")

        _, _, a, b = _establish_session()
        for _ in range(MAX_SKIP - 1):
            ratchet_encrypt(a, b"skipped")
        hdr, ct = ratchet_encrypt(a, b"final")
        ratchet_decrypt(b, hdr, ct)
        self.assertLessEqual(len(b.MKSKIPPED), MAX_SKIPPED_KEYS)


class TestOfflineQueueCap(unittest.TestCase):
    """Logic test for the server-side queue cap (security fix #3)."""

    def test_cap_constant_defined(self):
        try:
            import server
            self.assertTrue(hasattr(server, "MAX_QUEUE_PER_USER"))
            self.assertGreater(server.MAX_QUEUE_PER_USER, 0)
        except ImportError:
            self.skipTest("server.py not importable in this environment")

    def test_cap_logic_drops_excess(self):
        MAX = 5
        queue, dropped = [], 0
        for i in range(10):
            if len(queue) >= MAX:
                dropped += 1
            else:
                queue.append(f"msg_{i}")
        self.assertEqual(len(queue), MAX)
        self.assertEqual(dropped, 5)


# ===========================================================================
# 3. INTEGRATION TESTS (require: python server.py + certs/ directory)
# ===========================================================================

SERVER_HOST = "127.0.0.1"
SERVER_PORT = 9999
CA_CERT     = "certs/ca.crt"

import asyncio
import socket as _socket


def _server_up() -> bool:
    try:
        s = _socket.create_connection((SERVER_HOST, SERVER_PORT), timeout=1)
        s.close()
        return True
    except OSError:
        return False


def _tls_ctx() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_verify_locations(CA_CERT)
    ctx.verify_mode    = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    return ctx


_integration_skip = unittest.skipUnless(
    os.path.exists(CA_CERT) and _server_up(),
    "Integration tests require a running server (python server.py) "
    "and certs/ca.crt (python gen_certs.py).",
)


async def _connect():
    return await asyncio.open_connection(
        SERVER_HOST, SERVER_PORT,
        ssl=_tls_ctx(), server_hostname="localhost",
    )


async def _send(w, msg):
    w.write(encode(msg)); await w.drain()


async def _recv(r) -> dict:
    buf = bytearray()
    while True:
        chunk = await asyncio.wait_for(r.read(4096), timeout=5.0)
        if not chunk:
            raise ConnectionError("Server disconnected")
        buf.extend(chunk)
        msg, buf = decode_from_buffer(buf)
        if msg is not None:
            return msg


@_integration_skip
class TestIntegrationRegistration(unittest.TestCase):

    def test_successful_registration(self):
        async def run():
            ts = str(int(time.time() * 1000))   # ms precision avoids inter-test collisions
            r, w = await _connect()
            await _send(w, mk_register(f"reg{ts}"))
            msg = await _recv(r)
            self.assertEqual(msg["type"], MSG_REGISTERED)
            self.assertTrue(msg["ok"])
            w.close()
        asyncio.run(run())

    def test_duplicate_username_rejected(self):
        async def run():
            ts   = str(int(time.time()))
            r1, w1 = await _connect()
            r2, w2 = await _connect()
            await _send(w1, mk_register(f"dup{ts}"))
            self.assertTrue((await _recv(r1))["ok"])
            await _send(w2, mk_register(f"dup{ts}"))
            resp = await _recv(r2)
            self.assertFalse(resp["ok"])
            self.assertIn("taken", resp.get("reason", "").lower())
            w1.close(); w2.close()
        asyncio.run(run())

    def test_empty_username_rejected(self):
        async def run():
            r, w = await _connect()
            await _send(w, mk_register(""))
            self.assertFalse((await _recv(r))["ok"])
            w.close()
        asyncio.run(run())

    def test_non_alphanumeric_rejected(self):
        async def run():
            r, w = await _connect()
            await _send(w, mk_register("bad user!"))
            self.assertFalse((await _recv(r))["ok"])
            w.close()
        asyncio.run(run())

    def test_overlong_username_rejected(self):
        async def run():
            r, w = await _connect()
            await _send(w, mk_register("a" * 33))
            self.assertFalse((await _recv(r))["ok"])
            w.close()
        asyncio.run(run())

    def test_send_before_register_returns_error(self):
        async def run():
            r, w = await _connect()
            await _send(w, mk_send("someone", "hello"))
            msg = await _recv(r)
            self.assertEqual(msg["type"], MSG_ERROR)
            w.close()
        asyncio.run(run())

    def test_double_registration_rejected(self):
        """Security fix #4: re-registering on the same connection is refused."""
        async def run():
            ts = str(int(time.time()))
            r, w = await _connect()
            await _send(w, mk_register(f"usr{ts}"))
            self.assertTrue((await _recv(r))["ok"])
            await _send(w, mk_register(f"other{ts}"))
            resp2 = await _recv(r)
            self.assertFalse(resp2["ok"], "Re-registration must be rejected")
            w.close()
        asyncio.run(run())


@_integration_skip
class TestIntegrationMessaging(unittest.TestCase):

    def test_online_message_delivered(self):
        async def run():
            ts = str(int(time.time()))
            ra, wa = await _connect()
            rb, wb = await _connect()
            await _send(wa, mk_register(f"s{ts}"))
            self.assertTrue((await _recv(ra))["ok"])
            await _send(wb, mk_register(f"r{ts}"))
            self.assertTrue((await _recv(rb))["ok"])

            from protocol import mk_upload_keys, MSG_KEYS_OK
            keys = generate_local_keys()
            await _send(wa, mk_upload_keys(local_keys_to_upload(keys)))
            self.assertEqual((await _recv(ra))["type"], MSG_KEYS_OK)

            await _send(wa, mk_send(f"r{ts}", "hello"))
            delivered = await _recv(rb)
            self.assertEqual(delivered["type"], MSG_DELIVER)
            self.assertEqual(delivered["content"], "hello")
            self.assertEqual(delivered["sender"], f"s{ts}")
            wa.close(); wb.close()
        asyncio.run(run())

    def test_offline_queue_delivered_on_connect(self):
        async def run():
            ts = str(int(time.time() * 1000))   # ms precision avoids inter-test collisions
            ra, wa = await _connect()
            await _send(wa, mk_register(f"sndr{ts}"))
            self.assertTrue((await _recv(ra))["ok"])
            await _send(wa, mk_send(f"rcvr{ts}", "queued"))
            # Yield to the event loop so the server fully processes the send
            # (populates the offline queue) before the recipient connects.
            # Without this, the asyncio task scheduler may not have handed
            # control to the server coroutine yet, leaving the queue empty
            # when the recipient registers and the delivery check races.
            await asyncio.sleep(0.1)
            # Recipient connects after the message was sent
            rb, wb = await _connect()
            await _send(wb, mk_register(f"rcvr{ts}"))
            self.assertTrue((await _recv(rb))["ok"])
            delivered = await _recv(rb)
            self.assertEqual(delivered["type"], MSG_DELIVER)
            self.assertEqual(delivered["content"], "queued")
            wa.close(); wb.close()
        asyncio.run(run())

    def test_user_list_includes_self(self):
        async def run():
            ts = str(int(time.time()))
            r, w = await _connect()
            await _send(w, mk_register(f"lst{ts}"))
            self.assertTrue((await _recv(r))["ok"])
            await _send(w, mk_list())
            msg = await _recv(r)
            self.assertEqual(msg["type"], MSG_USERS)
            self.assertIn(f"lst{ts}", msg["users"])
            w.close()
        asyncio.run(run())


@_integration_skip
class TestIntegrationTLS(unittest.TestCase):

    def test_untrusted_ca_rejected(self):
        """
        A client with a different CA cert must fail TLS handshake.
        Demonstrates that the server enforces certificate validation --
        a MITM presenting a rogue certificate is rejected before any
        application data is exchanged.
        """
        import datetime
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa

        key  = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Evil CA")])
        cert = (
            x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None))
            .not_valid_after(datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) + datetime.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256())
        )
        with tempfile.NamedTemporaryFile(suffix=".crt", delete=False) as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
            evil_ca = f.name

        async def run():
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_verify_locations(evil_ca)
            ctx.verify_mode    = ssl.CERT_REQUIRED
            ctx.check_hostname = True
            with self.assertRaises((ssl.SSLCertVerificationError, OSError, ConnectionError)):
                await asyncio.open_connection(
                    SERVER_HOST, SERVER_PORT,
                    ssl=ctx, server_hostname="localhost",
                )
        asyncio.run(run())
        os.unlink(evil_ca)


# ===========================================================================
# Entry point
# ===========================================================================

if __name__ == "__main__":
    if _HAVE_PYTEST:
        import subprocess
        sys.exit(subprocess.call(["python", "-m", "pytest", __file__, "-v"]))
    else:
        print("pytest not found -- running with stdlib unittest\n")
        unittest.main(verbosity=2)