# SecureChat — CS4203 P2

A command-line end-to-end encrypted messaging system implementing the Signal protocol
stack: X3DH key agreement, Double Ratchet encryption, and Ed25519 message signing,
with TLS transport and scrypt-protected key storage.

---

## Security properties

| Property | Mechanism |
|---|---|
| End-to-end confidentiality | AES-256-GCM via Double Ratchet |
| Forward secrecy | Double Ratchet — fresh key per message |
| Break-in recovery | Double Ratchet DH ratchet step |
| Sender authentication | Ed25519 signature on every message |
| Non-repudiation | Ed25519 — only sender's device holds the private key |
| Key agreement | X3DH (Extended Triple Diffie-Hellman) |
| Server authentication | TLS with private CA — MITM cannot impersonate server |
| Transport confidentiality | TLS 1.2+ — metadata hidden from passive network attacker |
| Data at rest | AES-256-GCM key store, passphrase-derived via scrypt |

The server is an **untrusted relay**: it routes opaque ciphertext and never sees
plaintext, message keys, or private key material.

---

## Requirements

Python 3.11+ and the `cryptography` library:

```bash
pip install cryptography
```

Tested on Python 3.11 and 3.13. No other third-party dependencies.

---

## Setup

### 1. Generate TLS certificates (once only)

```bash
python gen_certs.py
```

This creates `certs/ca.crt`, `certs/server.crt`, and `certs/server.key`.
Distribute `certs/ca.crt` to every client machine. Keep `server.key` secret.

### 2. Start the server

```bash
python server.py
```

Options:

```
--host HOST     bind address        (default: 127.0.0.1)
--port PORT     listen port         (default: 9999)
--cert FILE     server certificate  (default: certs/server.crt)
--key  FILE     server private key  (default: certs/server.key)
```

### 3. Start a client

Open a new terminal for each user:

```bash
python client.py
```

On first run the client generates fresh identity keys and prompts for a passphrase
to protect them. On subsequent runs it prompts for the passphrase to unlock the
existing key store.

Options:

```
--host HOST             server address               (default: 127.0.0.1)
--port PORT             server port                  (default: 9999)
--keyfile FILE          encrypted key store path     (default: keystore.enc)
--ca-cert FILE          CA certificate to trust      (default: certs/ca.crt)
--server-hostname NAME  hostname in server's TLS cert (default: localhost)
```

To run two clients on the same machine, give each a separate key store:

```bash
python client.py --keyfile alice.enc
python client.py --keyfile bob.enc
```

---

## Commands

Once connected, register a username and start messaging:

```
/register <username>        register with the server
/msg <user> <text>          send an E2E encrypted message to <user>
/list                       list currently connected users
/fingerprint                show your own key fingerprint
/fingerprint <user>         show a peer's key fingerprint
/help                       show command reference
/quit                       disconnect and exit
```

### Example session

**Terminal 1 (Alice):**
```
/register alice
/msg bob Hello, Bob!
/fingerprint bob
  bob's fingerprint: A3F2 910C 4D78 BE21 F093 55EA
```

**Terminal 2 (Bob):**
```
/register bob
  alice: Hello, Bob!
/fingerprint alice
  alice's fingerprint: 7C81 3DE0 92FA B456 110C 8821
/msg alice Hi Alice — fingerprints match, we're secure.
```

---

## Key fingerprint verification

Fingerprints are 160-bit SHA-256 prefixes of each user's Ed25519 identity key,
displayed in groups of 4 hex characters.

To rule out a man-in-the-middle attack on key distribution, compare fingerprints
over a trusted side channel (phone call, in person). If they match, the session
keys were derived from each other's genuine public keys.

This is the same approach used by Signal (Safety Numbers) and WhatsApp
(Security Codes).

---

## Cryptographic design

### Key generation

Each client generates at startup:

- **IK** — X25519 identity key (long-term)
- **IK\_sign** — Ed25519 signing key (long-term, for non-repudiation)
- **SPK** — X25519 signed prekey (medium-term; signature verified during X3DH)
- **OPKs** — 10 X25519 one-time prekeys (consumed one per new session)

The public halves are uploaded to the server. Private keys never leave the device.

### Session establishment (X3DH)

When Alice sends her first message to Bob:

1. Alice fetches Bob's public key bundle from the server (IK, SPK, one OPK).
2. Alice verifies Bob's SPK signature against his Ed25519 identity key.
3. Alice performs four DH operations and derives a shared secret SK via HKDF-SHA256.
4. Alice seeds a Double Ratchet with SK and attaches the X3DH header to her first message.
5. Bob reconstructs SK from the header using his private keys and initialises his
   own ratchet — without any further round trips.

If Bob's OPK supply runs low (≤ 3 remaining), the server notifies him and he
automatically generates and uploads a fresh batch.

### Message encryption (Double Ratchet)

Every message uses a fresh key derived by advancing the ratchet:

- **Symmetric ratchet** — HMAC-SHA256 chain advances with each message, providing
  forward secrecy within a chain.
- **DH ratchet** — a new X25519 key pair is introduced on reply, refreshing the
  root key and providing break-in recovery.
- Messages are encrypted with **AES-256-GCM** (nonce || ciphertext || tag).
  The ratchet header is used as AEAD associated data, binding it to the ciphertext.

### Message signing

Before encryption, every message is signed with the sender's Ed25519 key.
The signature travels inside the ciphertext (server never sees it).
The recipient verifies the signature after decryption. A failed verification
is surfaced as a security alert and the message is rejected.

### Key store (data at rest)

Private keys are serialised to JSON, encrypted with AES-256-GCM, and written
to disk. The encryption key is derived from the user's passphrase using scrypt
(N=2^15, r=8, p=1 — ~32 MB RAM, ~0.3 s) with a fresh random 32-byte salt per
save. A wrong passphrase or any bit-flip in the file is detected by the GCM
authentication tag. File permissions are set to 0600 (owner read/write only).

---

## Threat model

### What the system protects against

- **Passive network attacker** — TLS encrypts all traffic; payload is also
  E2E encrypted so the server cannot read it even if TLS is stripped.
- **Active network MITM** — TLS with private CA pinning prevents server
  impersonation. Key fingerprints allow users to detect MITM on key distribution.
- **Compromised server** — server stores only public keys and ciphertext;
  it cannot decrypt messages or forge signatures.
- **Device theft / file system access** — the key store is encrypted under a
  passphrase with a memory-hard KDF; brute-force is expensive.
- **Key compromise (past messages)** — Double Ratchet forward secrecy means
  compromising today's key does not expose past messages.
- **Key compromise (future messages)** — Double Ratchet break-in recovery means
  the session heals after a compromise once the attacker loses access.
- **Message forgery / tampering** — AES-GCM authentication and Ed25519 signatures
  ensure any alteration is detected and rejected.
- **Replay attacks** — ratchet message counters and per-message nonces prevent
  replaying or reordering messages within a session.

### Known limitations

- **Trust On First Use (TOFU)** — the server is trusted to serve genuine public
  keys. Without out-of-band fingerprint verification, a malicious server could
  substitute its own keys (and the system provides no PKI to prevent this
  automatically). Fingerprint verification is the manual mitigation.
- **Server metadata** — the server knows who is online and who messages whom
  (traffic analysis). It does not know message content.
- **No SPK rotation** — signed prekeys are not currently rotated on a schedule.
  Long-lived SPKs are a minor weakening of X3DH's forward secrecy guarantee
  for the first message of a session.
- **No certificate revocation** — the self-signed CA has no CRL or OCSP.
  Revoking a compromised server certificate requires redistributing a new CA.
- **In-memory session state** — Double Ratchet sessions are not persisted to disk.
  A client restart loses active sessions; the peer must reinitiate with a new
  X3DH handshake.

---

## File overview

| File | Purpose |
|---|---|
| `server.py` | Async TCP server — registers users, stores public key bundles, routes ciphertext |
| `client.py` | CLI client — key setup, X3DH, Double Ratchet, message signing |
| `crypto.py` | All cryptographic primitives — X3DH, Double Ratchet, AEAD, key store |
| `protocol.py` | Length-prefixed JSON message framing and message-type constants |
| `gen_certs.py` | Generates self-signed CA and server TLS certificate |
| `certs/` | CA and server certificates (generated by `gen_certs.py`) |
| `keystore.enc` | Encrypted client key store (generated on first run) |
