"""
crypto.py — X3DH + Double Ratchet end-to-end encryption for SecureChat.

Primitives
----------
  X25519       DH key agreement
  Ed25519      signing the Signed PreKey (SPK)
  HKDF-SHA256  key derivation
  scrypt       password-based key derivation (for the key store)
  AES-256-GCM  authenticated encryption (AEAD)

Protocol sketch
---------------
  Registration  →  generate (IK, SPK, OPKs); upload public halves to server
  First message →  X3DH: fetch recipient's public bundle, derive shared secret SK
                   then seed a Double Ratchet with SK
  All messages  →  encrypted with the Double Ratchet (fresh key per message,
                   forward secrecy + break-in recovery)

Key store (data at rest)
------------------------
  All private key material is serialised to JSON, then encrypted with
  AES-256-GCM under a key derived from the user's passphrase via scrypt
  (N=2^15, r=8, p=1 → ~32 MB RAM, ~0.3 s).  The resulting blob is written
  to a file; the passphrase never touches disk.
"""

import os
import json
import hmac
import hashlib
import base64
from dataclasses import dataclass, field
from typing import Optional

from cryptography.exceptions import InvalidTag, InvalidSignature
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# Encoding helpers 

def b64enc(b: bytes) -> str:
    return base64.b64encode(b).decode()

def b64dec(s: str) -> bytes:
    return base64.b64decode(s)

def xpub_bytes(key: X25519PublicKey) -> bytes:
    return key.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )

def xpub_from_bytes(b: bytes) -> X25519PublicKey:
    return X25519PublicKey.from_public_bytes(b)

def edpub_bytes(key: Ed25519PublicKey) -> bytes:
    return key.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


# Low-level crypto primitives 

def _dh(private: X25519PrivateKey, public: X25519PublicKey) -> bytes:
    return private.exchange(public)

def kdf_rk(rk: bytes, dh_out: bytes) -> tuple[bytes, bytes]:
    """Root-chain KDF.  Returns (new_rk 32B, new_ck 32B)."""
    out = HKDF(
        algorithm=hashes.SHA256(), length=64,
        salt=rk, info=b"SecureChat-RatchetRootKey",
    ).derive(dh_out)
    return out[:32], out[32:]

def kdf_ck(ck: bytes) -> tuple[bytes, bytes]:
    """Symmetric-ratchet KDF.  Returns (new_ck 32B, mk 32B)."""
    new_ck = hmac.new(ck, b'\x02', hashlib.sha256).digest()
    mk     = hmac.new(ck, b'\x01', hashlib.sha256).digest()
    return new_ck, mk

def aead_encrypt(mk: bytes, plaintext: bytes, aad: bytes) -> bytes:
    """AES-256-GCM.  Returns nonce(12B) || ciphertext+tag."""
    nonce = os.urandom(12)
    return nonce + AESGCM(mk).encrypt(nonce, plaintext, aad)

def aead_decrypt(mk: bytes, payload: bytes, aad: bytes) -> bytes:
    """AES-256-GCM.  payload = nonce(12B) || ciphertext+tag."""
    return AESGCM(mk).decrypt(payload[:12], payload[12:], aad)


# Key bundle types 

NUM_OPKS = 10   # one-time prekeys uploaded at registration

@dataclass
class LocalKeyBundle:
    """All key material for one user — private keys never leave the device."""
    ik:      X25519PrivateKey                       # Identity Key
    ik_sign: Ed25519PrivateKey                      # signs the SPK
    spk:     X25519PrivateKey                       # Signed PreKey
    spk_id:  int
    spk_sig: bytes                                  # ik_sign.sign(spk_pub)
    opks:    list[tuple[int, X25519PrivateKey]]     # [(id, key), …]

@dataclass
class PublicKeyBundle:
    """Recipient's public key bundle as served by the server."""
    ik_pub:      bytes
    ik_sign_pub: bytes          # Ed25519 public key (verifies spk_sig)
    spk_pub:     bytes
    spk_id:      int
    spk_sig:     bytes
    opk_pub:     Optional[bytes]   # None if server ran out of OPKs
    opk_id:      Optional[int]

def generate_local_keys() -> LocalKeyBundle:
    ik      = X25519PrivateKey.generate()
    ik_sign = Ed25519PrivateKey.generate()
    spk     = X25519PrivateKey.generate()
    spk_pub = xpub_bytes(spk.public_key())
    opks    = [(i, X25519PrivateKey.generate()) for i in range(1, NUM_OPKS + 1)]
    return LocalKeyBundle(
        ik=ik, ik_sign=ik_sign,
        spk=spk, spk_id=1, spk_sig=ik_sign.sign(spk_pub),
        opks=opks,
    )

def local_keys_to_upload(bundle: LocalKeyBundle) -> dict:
    """Serialize the public half of a LocalKeyBundle for server upload."""
    return {
        "ik_pub":      b64enc(xpub_bytes(bundle.ik.public_key())),
        "ik_sign_pub": b64enc(edpub_bytes(bundle.ik_sign.public_key())),
        "spk_pub":     b64enc(xpub_bytes(bundle.spk.public_key())),
        "spk_id":      bundle.spk_id,
        "spk_sig":     b64enc(bundle.spk_sig),
        "opks": [
            {"id": oid, "pub": b64enc(xpub_bytes(okey.public_key()))}
            for oid, okey in bundle.opks
        ],
    }

def public_bundle_from_dict(d: dict) -> PublicKeyBundle:
    opk = d.get("opk")   # server already popped one OPK (or None)
    return PublicKeyBundle(
        ik_pub      = b64dec(d["ik_pub"]),
        ik_sign_pub = b64dec(d["ik_sign_pub"]),
        spk_pub     = b64dec(d["spk_pub"]),
        spk_id      = d["spk_id"],
        spk_sig     = b64dec(d["spk_sig"]),
        opk_pub     = b64dec(opk["pub"]) if opk else None,
        opk_id      = opk["id"]          if opk else None,
    )


# X3DH

@dataclass
class X3DHHeader:
    """
    Alice's handshake info included in her first message to Bob.
    Bob uses this to recompute the same shared secret SK, and to
    store Alice's Ed25519 signing key for verifying future messages.
    """
    ik_pub:      bytes          # Alice's identity public key (X25519 raw)
    ik_sign_pub: bytes          # Alice's Ed25519 signing key (for non-repudiation)
    ek_pub:      bytes          # Alice's ephemeral public key (X25519 raw)
    spk_id:      int            # which SPK of Bob's was used
    opk_id:      Optional[int]

    def to_dict(self) -> dict:
        return {
            "ik_pub":      b64enc(self.ik_pub),
            "ik_sign_pub": b64enc(self.ik_sign_pub),
            "ek_pub":      b64enc(self.ek_pub),
            "spk_id":      self.spk_id,
            "opk_id":      self.opk_id,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "X3DHHeader":
        return cls(
            ik_pub      = b64dec(d["ik_pub"]),
            ik_sign_pub = b64dec(d["ik_sign_pub"]),
            ek_pub      = b64dec(d["ek_pub"]),
            spk_id      = d["spk_id"],
            opk_id      = d.get("opk_id"),
        )


def x3dh_send(our: LocalKeyBundle, their: PublicKeyBundle) -> tuple[bytes, X3DHHeader]:
    """
    Alice initiates X3DH with Bob.

    Returns (SK, x3dh_header_to_attach_to_first_message).
    Raises ValueError if Bob's SPK signature does not verify.
    """
    # Authenticate Bob's SPK against his identity signing key
    Ed25519PublicKey.from_public_bytes(their.ik_sign_pub).verify(
        their.spk_sig, their.spk_pub
    )

    ek        = X25519PrivateKey.generate()
    their_ik  = xpub_from_bytes(their.ik_pub)
    their_spk = xpub_from_bytes(their.spk_pub)

    dh1 = _dh(our.ik, their_spk)   # DH(IK_A, SPK_B)
    dh2 = _dh(ek,     their_ik)    # DH(EK_A, IK_B)
    dh3 = _dh(ek,     their_spk)   # DH(EK_A, SPK_B)
    ikm = dh1 + dh2 + dh3

    opk_id = None
    if their.opk_pub is not None:
        ikm   += _dh(ek, xpub_from_bytes(their.opk_pub))  # DH(EK_A, OPK_B)
        opk_id = their.opk_id

    sk  = _x3dh_kdf(ikm)
    hdr = X3DHHeader(
        ik_pub      = xpub_bytes(our.ik.public_key()),
        ik_sign_pub = edpub_bytes(our.ik_sign.public_key()),
        ek_pub      = xpub_bytes(ek.public_key()),
        spk_id      = their.spk_id,
        opk_id      = opk_id,
    )
    return sk, hdr


def x3dh_receive(our: LocalKeyBundle, hdr: X3DHHeader) -> bytes:
    """
    Bob derives the same SK from Alice's handshake header.
    Removes the consumed OPK from our.opks (if one was used).
    """
    if hdr.spk_id != our.spk_id:
        raise ValueError(f"Unknown SPK id {hdr.spk_id}")

    their_ik = xpub_from_bytes(hdr.ik_pub)
    their_ek = xpub_from_bytes(hdr.ek_pub)

    dh1 = _dh(our.spk, their_ik)   # DH(SPK_B, IK_A)
    dh2 = _dh(our.ik,  their_ek)   # DH(IK_B, EK_A)
    dh3 = _dh(our.spk, their_ek)   # DH(SPK_B, EK_A)
    ikm = dh1 + dh2 + dh3

    if hdr.opk_id is not None:
        opk = next((k for i, k in our.opks if i == hdr.opk_id), None)
        if opk is None:
            raise ValueError(f"Unknown OPK id {hdr.opk_id}")
        ikm    += _dh(opk, their_ek)   # DH(OPK_B, EK_A)
        our.opks = [(i, k) for i, k in our.opks if i != hdr.opk_id]

    return _x3dh_kdf(ikm)


def _x3dh_kdf(ikm: bytes) -> bytes:
    """
    HKDF-SHA256 with the Signal-style 0xFF domain-separator prefix.
    Produces the 32-byte session root key SK.
    """
    F    = b'\xff' * 32      # Curve25519 field-width domain separator
    salt = b'\x00' * 32
    return HKDF(
        algorithm=hashes.SHA256(), length=32,
        salt=salt, info=b"SecureChat X3DH v1",
    ).derive(F + ikm)


# Double Ratchet

MAX_SKIP = 1000   # hard cap on stored out-of-order message keys
MAX_SKIPPED_KEYS = 2000 # max total cached skipped message keys (DoS guard)

@dataclass
class RatchetState:
    DHs: X25519PrivateKey            # our current ratchet key pair (sending)
    DHr: Optional[X25519PublicKey]   # their current ratchet public key
    RK:  bytes                       # 32-byte root key
    CKs: Optional[bytes]             # sending chain key
    CKr: Optional[bytes]             # receiving chain key
    Ns:  int = 0                     # message counter for sending chain
    Nr:  int = 0                     # message counter for receiving chain
    PN:  int = 0                     # length of previous sending chain
    MKSKIPPED: dict = field(default_factory=dict)   # {(dhr_bytes, n): mk}

@dataclass
class RatchetHeader:
    dh: bytes   # sender's current ratchet public key (X25519 raw)
    pn: int     # previous sending-chain length
    n:  int     # message number in current sending chain

    def aad(self) -> bytes:
        """Canonical encoding used as AEAD associated data."""
        return self.dh + self.pn.to_bytes(4, "big") + self.n.to_bytes(4, "big")

    def to_dict(self) -> dict:
        return {"dh": b64enc(self.dh), "pn": self.pn, "n": self.n}

    @classmethod
    def from_dict(cls, d: dict) -> "RatchetHeader":
        return cls(dh=b64dec(d["dh"]), pn=d["pn"], n=d["n"])


def ratchet_init_sender(sk: bytes, bob_spk_pub: X25519PublicKey) -> RatchetState:
    """
    Alice initialises the Double Ratchet as the first sender.
    bob_spk_pub is the same SPK used during X3DH.
    """
    dhs     = X25519PrivateKey.generate()
    rk, cks = kdf_rk(sk, _dh(dhs, bob_spk_pub))
    return RatchetState(DHs=dhs, DHr=bob_spk_pub, RK=rk, CKs=cks, CKr=None)


def ratchet_init_receiver(sk: bytes, our_spk: X25519PrivateKey) -> RatchetState:
    """
    Bob initialises the Double Ratchet as the first receiver.
    our_spk is the same SPK Bob uploaded and Alice consumed in X3DH.
    """
    return RatchetState(DHs=our_spk, DHr=None, RK=sk, CKs=None, CKr=None)


def ratchet_encrypt(state: RatchetState, plaintext: bytes) -> tuple[RatchetHeader, bytes]:
    """Encrypt one message.  Returns (header, ciphertext)."""
    state.CKs, mk = kdf_ck(state.CKs)
    hdr           = RatchetHeader(
        dh=xpub_bytes(state.DHs.public_key()), pn=state.PN, n=state.Ns
    )
    state.Ns += 1
    return hdr, aead_encrypt(mk, plaintext, hdr.aad())


def ratchet_decrypt(state: RatchetState, hdr: RatchetHeader, ciphertext: bytes) -> bytes:
    """Decrypt one message, stepping the ratchet as needed."""
    # 1. Out-of-order / skipped-message cache
    skip_key = (hdr.dh, hdr.n)
    if skip_key in state.MKSKIPPED:
        mk = state.MKSKIPPED.pop(skip_key)
        return aead_decrypt(mk, ciphertext, hdr.aad())

    dhr_bytes = xpub_bytes(state.DHr) if state.DHr is not None else None

    # 2. DH ratchet step when we see a new public key from the sender
    if hdr.dh != dhr_bytes:
        _skip_message_keys(state, hdr.pn)   # save any skipped keys on old chain
        _do_dh_ratchet(state, hdr)

    # 3. Symmetric ratchet forward to reach message n
    _skip_message_keys(state, hdr.n)
    state.CKr, mk = kdf_ck(state.CKr)
    state.Nr      += 1
    return aead_decrypt(mk, ciphertext, hdr.aad())


def _skip_message_keys(state: RatchetState, until: int) -> None:
    if state.Nr + MAX_SKIP < until:
        raise ValueError("Too many skipped messages, possible desync or attack")
    if state.CKr is not None:
        dhr_b = xpub_bytes(state.DHr) if state.DHr is not None else b""
        while state.Nr < until:
            # evict oldes cached key if we've hit the oldest cap
            if len(state.MKSKIPPED) >= MAX_SKIPPED_KEYS:
                oldest = next(iter(state.MKSKIPPED))
                del state.MKSKIPPED[oldest]
            state.CKr, mk = kdf_ck(state.CKr)
            state.MKSKIPPED[(dhr_b, state.Nr)] = mk
            state.Nr += 1


def _do_dh_ratchet(state: RatchetState, hdr: RatchetHeader) -> None:
    state.PN  = state.Ns
    state.Ns  = 0
    state.Nr  = 0
    state.DHr = xpub_from_bytes(hdr.dh)
    # Receiving chain from new DH output with their new key
    state.RK, state.CKr = kdf_rk(state.RK, _dh(state.DHs, state.DHr))
    # Generate our own new ratchet key pair and derive sending chain
    state.DHs            = X25519PrivateKey.generate()
    state.RK, state.CKs  = kdf_rk(state.RK, _dh(state.DHs, state.DHr))


# Key store (data at rest) 
#
# Threat model: the attacker has read access to the file system (e.g. stolen
# laptop, backup, memory snapshot) but does not know the user's passphrase.
#
# Defence:
#   1. Derive a 256-bit wrapping key from the passphrase with scrypt
#      (N=2^15, r=8, p=1 → ~32 MB RAM, ~0.3 s on modern hardware).
#      The memory-hardness means GPU/ASIC brute-force is expensive.
#   2. Encrypt the serialised key bundle with AES-256-GCM.
#      Any bit-flip in the file is detected (authentication tag).
#   3. A fresh random salt is generated per save, so encrypting the
#      same keys twice produces a completely different ciphertext.
#   4. File permissions are set to 0o600 (owner read/write only).
#
# On-disk JSON envelope
# ---------------------
#   {
#     "v":     1,          — format version
#     "kdf":   "scrypt",
#     "salt":  "<base64>", — 32 random bytes
#     "N":     32768,      — scrypt cost parameters
#     "r":     8,
#     "p":     1,
#     "nonce": "<base64>", — 12-byte AES-GCM nonce
#     "ct":    "<base64>"  — ciphertext + 16-byte GCM tag
#   }

_SCRYPT_N = 1 << 15   # 32 768 — ~32 MB RAM
_SCRYPT_R = 8
_SCRYPT_P = 1
_KS_AAD   = b"SecureChat-Keystore-v1"   # authenticated but not encrypted


def _xpriv_bytes(key: X25519PrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )

def _edpriv_bytes(key: Ed25519PrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )


def _serialize_keys(bundle: LocalKeyBundle) -> bytes:
    """Serialize all private key material to JSON bytes."""
    data = {
        "ik":      b64enc(_xpriv_bytes(bundle.ik)),
        "ik_sign": b64enc(_edpriv_bytes(bundle.ik_sign)),
        "spk":     b64enc(_xpriv_bytes(bundle.spk)),
        "spk_id":  bundle.spk_id,
        "spk_sig": b64enc(bundle.spk_sig),
        "opks": [
            {"id": oid, "priv": b64enc(_xpriv_bytes(okey))}
            for oid, okey in bundle.opks
        ],
    }
    return json.dumps(data).encode()


def _deserialize_keys(raw: bytes) -> LocalKeyBundle:
    """Reconstruct a LocalKeyBundle from serialised bytes."""
    data    = json.loads(raw.decode())
    ik      = X25519PrivateKey.from_private_bytes(b64dec(data["ik"]))
    ik_sign = Ed25519PrivateKey.from_private_bytes(b64dec(data["ik_sign"]))
    spk     = X25519PrivateKey.from_private_bytes(b64dec(data["spk"]))
    opks    = [
        (entry["id"], X25519PrivateKey.from_private_bytes(b64dec(entry["priv"])))
        for entry in data["opks"]
    ]
    return LocalKeyBundle(
        ik=ik, ik_sign=ik_sign,
        spk=spk, spk_id=data["spk_id"], spk_sig=b64dec(data["spk_sig"]),
        opks=opks,
    )


def _derive_wrapping_key(passphrase: str, salt: bytes) -> bytes:
    """Derive a 256-bit AES key from the passphrase using scrypt."""
    return Scrypt(
        salt=salt, length=32,
        n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P,
    ).derive(passphrase.encode())


def save_keystore(bundle: LocalKeyBundle, path: str, passphrase: str) -> None:
    """
    Encrypt bundle's private keys with passphrase and write to path.

    Raises OSError if the file cannot be written.
    """
    import pathlib

    salt  = os.urandom(32)
    nonce = os.urandom(12)
    key   = _derive_wrapping_key(passphrase, salt)
    ct    = AESGCM(key).encrypt(nonce, _serialize_keys(bundle), _KS_AAD)

    envelope = {
        "v":     1,
        "kdf":   "scrypt",
        "salt":  b64enc(salt),
        "N":     _SCRYPT_N,
        "r":     _SCRYPT_R,
        "p":     _SCRYPT_P,
        "nonce": b64enc(nonce),
        "ct":    b64enc(ct),
    }

    p = pathlib.Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(envelope, indent=2))
    # Restrict to owner read/write only (no effect on Windows)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def load_keystore(path: str, passphrase: str) -> LocalKeyBundle:
    """
    Load and decrypt the key store at path.

    Raises:
        FileNotFoundError  — if path does not exist
        ValueError         — if the passphrase is wrong or the file is corrupt
    """
    import pathlib

    raw = pathlib.Path(path).read_text()
    try:
        env = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Key store is not valid JSON: {exc}") from exc

    if env.get("v") != 1 or env.get("kdf") != "scrypt":
        raise ValueError("Unsupported key store format")

    salt  = b64dec(env["salt"])
    nonce = b64dec(env["nonce"])
    ct    = b64dec(env["ct"])

    # Validate KDF cost BEFORE deriving the key.
    # An attacker with write access could set N=1 to make brute-forcing trivially
    # cheap; checking here means we never do cheap key derivation on a tampered file.
    if env.get("N", 0) < _SCRYPT_N or env.get("r", 0) < _SCRYPT_R or env.get("p", 0) < _SCRYPT_P:
        raise ValueError(
            "Key store was created with weakened KDF parameters — refusing to load. "
            "Delete the file and re-register to generate a new key store."
        )

    key   = Scrypt(
        salt=salt, length=32,
        n=env["N"], r=env["r"], p=env["p"],
    ).derive(passphrase.encode())

    try:
        plaintext = AESGCM(key).decrypt(nonce, ct, _KS_AAD)
    except InvalidTag:
        raise ValueError("Wrong passphrase or corrupted key store")

    return _deserialize_keys(plaintext)


# Message signing (non-repudiation) 
#
# Every outgoing message is signed with the sender's Ed25519 identity key
# before being encrypted.  The signature travels inside the ciphertext, so
# the server never sees it.
#
# Why this provides non-repudiation
#
# Alice's Ed25519 private key never leaves her device (it lives only in her
# encrypted key store).  A valid signature under her public key is therefore
# proof that her device produced the message.  Bob can keep the decrypted
# (plaintext + signature) pair as evidence; Alice cannot plausibly deny it.
#
# What is signed
#
# The raw UTF-8 plaintext bytes.  No timestamp or recipient name is bound into
# the signature here; the Double Ratchet header already ties the ciphertext to
# the session, and the X3DH handshake already binds the session to both
# parties' identities.

def fingerprint(pub_bytes: bytes) -> str:
    """
    Human-readable 160-bit fingerprint of a public key (SHA-256, first 40 hex chars).

    Displayed in groups of 4 so users can compare them out-of-band
    (phone call, in person) to detect a MITM on the key server.
    Example: A3F2 910C 4D78 BE21 F093 55EA
    """
    digest = hashlib.sha256(pub_bytes).hexdigest().upper()[:40]
    return ' '.join(digest[i:i+4] for i in range(0, 40, 4))


def generate_opks(start_id: int, count: int) -> list[tuple[int, X25519PrivateKey]]:
    """Generate `count` fresh one-time prekeys with IDs starting at `start_id`."""
    return [(start_id + i, X25519PrivateKey.generate()) for i in range(count)]


def sign_message(signing_key: Ed25519PrivateKey, plaintext: bytes) -> bytes:
    """Return a 64-byte Ed25519 signature over plaintext."""
    return signing_key.sign(plaintext)


def verify_message_signature(
    signing_pub_bytes: bytes, plaintext: bytes, sig: bytes
) -> None:
    """
    Verify an Ed25519 signature over plaintext.

    Raises ValueError if the signature is invalid or the key is malformed.
    The caller should treat a raised exception as a forgery / tampering alert.
    """
    try:
        Ed25519PublicKey.from_public_bytes(signing_pub_bytes).verify(sig, plaintext)
    except InvalidSignature:
        raise ValueError("Invalid signature — message may be forged or tampered")