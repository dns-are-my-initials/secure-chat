"""
gen_certs.py: Generate a self-signed CA and a server certificate.
 
Run this ONCE before starting the server for the first time:
  python3 gen_certs.py
 
Creates a certs/ directory containing:
  ca.crt        — CA certificate (distributed to all clients)
  server.crt    — Server certificate (signed by our CA)
  server.key    — Server private key (keep this secret!)
 
How it works:
  We act as our own Certificate Authority (CA). The CA is just a
  trusted third party that vouches for identities by signing certs.
  Because we control the CA, we can issue a cert for our server.
  Clients are configured to trust only our CA, so they will accept
  our server cert and reject anything else — including a
  man-in-the-middle attacker's fake cert.
"""

import datetime
import getpass
import os
from pathlib import Path

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

CERTS_DIR = Path("certs")
CA_KEY_FILE   = CERTS_DIR / "ca.key"
CA_CERT_FILE  = CERTS_DIR / "ca.crt"
SRV_KEY_FILE  = CERTS_DIR / "server.key"
SRV_CERT_FILE = CERTS_DIR / "server.crt"

NOW = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
ONE_YEAR = datetime.timedelta(days=365)

def make_key() -> rsa.RSAPrivateKey:
    """Generate a 2048-bit RSA private key."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)
 
def save_key(key, path: Path, encryption=None):
    path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=encryption or serialization.NoEncryption(),
        )
    )
    os.chmod(path, 0o600)   # owner read-only
    print(f"  Wrote {path}")
 
def save_cert(cert, path: Path):
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    print(f"  Wrote {path}")
 

def build_ca():
    """Create a self-signed CA certificate."""
    key = make_key()
 
    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "SecureChat CA"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SecureChat"),
    ])
 
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)                        # self-signed: issuer == subject
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW)
        .not_valid_after(NOW + ONE_YEAR)
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None), critical=True
        )
        .sign(key, hashes.SHA256())
    )
    return key, cert
 
 
def build_server_cert(ca_key, ca_cert):
    """Create a server certificate signed by our CA."""
    key = make_key()
 
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
        ]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW)
        .not_valid_after(NOW + ONE_YEAR)
        .add_extension(
            # SAN tells TLS what hostnames this cert is valid for
            x509.SubjectAlternativeName([
                x509.DNSName("localhost"),
                x509.IPAddress(__import__("ipaddress").IPv4Address("127.0.0.1")),
            ]),
            critical=False,
        )
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None), critical=True
        )
        .sign(ca_key, hashes.SHA256())             # signed by our CA
    )
    return key, cert
 
 
def main():
    CERTS_DIR.mkdir(exist_ok=True)
    print("Generating certificates...")
 
    print("\n[1/2] Certificate Authority")
    ca_key, ca_cert = build_ca()

    # Encrypt the CA key with a passphrase.  The CA key is only needed to sign
    # certificates — it is never loaded by the server at runtime.  Protecting it
    # means a file-system attacker cannot issue fake server certificates.
    print("  Enter a passphrase to protect the CA private key.")
    print("  (Leave blank to skip — not recommended.)")
    ca_pw = getpass.getpass("  CA key passphrase: ")
    if ca_pw:
        ca_encryption = serialization.BestAvailableEncryption(ca_pw.encode())
    else:
        ca_encryption = serialization.NoEncryption()
        print("  WARNING: CA key saved unencrypted — keep certs/ca.key offline or delete it after use.")

    save_key(ca_key, CA_KEY_FILE, ca_encryption)
    save_cert(ca_cert, CA_CERT_FILE)
 
    print("\n[2/2] Server certificate (signed by CA)")
    srv_key, srv_cert = build_server_cert(ca_key, ca_cert)
    save_key(srv_key, SRV_KEY_FILE)
    save_cert(srv_cert, SRV_CERT_FILE)
 
    print("\nDone. Distribute certs/ca.crt to all clients.")
    print("  Keep certs/server.key and certs/ca.key secret.\n")
 
 
if __name__ == "__main__":
    main()
 

