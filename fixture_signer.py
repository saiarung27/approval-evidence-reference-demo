"""Synthetic signer ONLY. Published scalar=1 is deliberately insecure for real use.
The verifier imports no signing secret. ES256 compact JWS with deterministic
test signatures (RFC6979 via cryptography).
"""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from example import COMPANY, ACCOUNT, ISSUER, NONCE, NOW, HEADER, b64url, canonical, operation_hash

def sign_evidence(body, header=HEADER):
    protected = b64url(canonical(header).encode("utf-8"))
    payload = b64url(canonical(body).encode("utf-8"))
    key = ec.derive_private_key(1, ec.SECP256R1())
    der = key.sign(f"{protected}.{payload}".encode("ascii"),
                   ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
    r, s = decode_dss_signature(der)
    return f"{protected}.{payload}.{b64url(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"

def claims(op, **changes):
    body = {"iss": ISSUER, "aud": COMPANY, "sub": ACCOUNT, "nonce": NONCE, "iat": NOW,
            "jti": "att_synth1", "operation_id": op["operation_id"], "revision": op["revision"],
            "operation_hash": operation_hash(op), "answer": {"outcome": "yes"}, "mock": True}
    body.update(changes)
    return body

def issue_evidence(op, **changes):
    return sign_evidence(claims(op, **changes))
