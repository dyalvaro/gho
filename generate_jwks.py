"""
Generate a JWKS (JSON Web Key Set) JSON file from an X.509 public certificate.
This produces the JSON file you upload to your GitHub repo and serve
via GitHub Pages as your JWK Set URL for Epic.

Run this once (or whenever you rotate keys). Output: jwks.json

Requires: pip install cryptography
"""

import json
import base64
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa

CERT_PATH = "public_cert.pem"
OUTPUT_PATH = "jwks.json"
KID = "nonprod-key-2026-05"  # any unique identifier; must match the kid in your JWT header


def base64url_uint(value: int) -> str:
    """Encode an integer as base64url without padding (per RFC 7518)."""
    byte_length = (value.bit_length() + 7) // 8
    value_bytes = value.to_bytes(byte_length, byteorder="big")
    return base64.urlsafe_b64encode(value_bytes).rstrip(b"=").decode("ascii")


def main():
    with open(CERT_PATH, "rb") as f:
        cert = x509.load_pem_x509_certificate(f.read())

    public_key = cert.public_key()

    if not isinstance(public_key, rsa.RSAPublicKey):
        raise ValueError("Expected an RSA public key in the certificate.")

    public_numbers = public_key.public_numbers()

    jwk = {
        "kty": "RSA",
        "use": "sig",
        "alg": "RS384",
        "kid": KID,
        "n": base64url_uint(public_numbers.n),
        "e": base64url_uint(public_numbers.e),
    }

    jwks = {"keys": [jwk]}

    with open(OUTPUT_PATH, "w") as f:
        json.dump(jwks, f, indent=2)
        f.write("\n")

    print(f"Wrote {OUTPUT_PATH} with kid={KID}")


if __name__ == "__main__":
    main()
