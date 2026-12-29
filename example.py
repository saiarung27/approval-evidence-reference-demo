#!/usr/bin/env python3
"""Offline synthetic evidence verifier. Not Poppy conformance or a payment implementation.
No payments, no network, no owner identity verification.
"""
import base64
import hashlib
import json
import re
import sqlite3
import sys
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

COMPANY = "https://shop.example"
OTHER_COMPANY = "https://other.example"
ISSUER = "https://verifier.example"
ACCOUNT = "acct_synth"
NONCE = "n_synth1"
NOW = 1798560000  # synthetic 2026-12-29T16:00:00Z
REQUESTED_AT = NOW - 10
SKEW = 30
HEADER = {"typ": "poppy-assurance+jwt", "alg": "ES256", "kid": "synthetic-test"}
# Deliberately public fixture key, from private scalar 1. Never trust in real use.
PUBLIC_KEY = b"""-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEaxfR8uEsQkf4vOblY6RA8ncDfYEt
6zOg9KE5RdiYwpZP40Li/hp/m47n60p8D54WK84zV2sxXs7LtkBoN79R9Q==
-----END PUBLIC KEY-----
"""

def b64url(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")

def unb64(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise ValueError("invalid base64url")
    decoded = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if b64url(decoded) != value:
        raise ValueError("noncanonical base64url")
    return decoded

def canonical(obj):
    """Restricted RFC 8785-compatible values: no floating point.
    UTF-16 property ordering; integer range limited to exact I-JSON numbers.
    """
    if isinstance(obj, dict):
        if not all(isinstance(k, str) for k in obj):
            raise ValueError("object key must be a string")
        return "{" + ",".join(canonical(k) + ":" + canonical(obj[k])
                              for k in sorted(obj, key=lambda k: k.encode("utf-16-be"))) + "}"
    if isinstance(obj, list):
        return "[" + ",".join(canonical(x) for x in obj) + "]"
    if isinstance(obj, bool) or obj is None or isinstance(obj, str):
        if isinstance(obj, str):
            obj.encode("utf-8")  # reject unpaired surrogates
        return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    if isinstance(obj, int) and abs(obj) <= 9007199254740991:
        return str(obj)
    raise ValueError("unsupported value; use decimal strings for amounts")

def parse_json(value):
    def unique(pairs):
        obj = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError("duplicate JSON property")
            obj[k] = v
        return obj
    obj = json.loads(value.decode("utf-8"), object_pairs_hook=unique)
    canonical(obj)  # reject unsupported JSON values, including NaN / floats
    if not isinstance(obj, dict):
        raise ValueError("JSON object required")
    return obj

def utc_whole_seconds(value):
    # The proposed profile accepts offsets, but does not round non-zero fractions.
    if not isinstance(value, str) or not re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.0+)?(?:Z|[+-]\d{2}:\d{2})", value
    ) or value.endswith("-00:00"):
        raise ValueError("expiry must be a known RFC3339 whole-second timestamp")
    if value[-1] != "Z":
        hours, minutes = map(int, value[-5:].split(":"))
        if hours > 23 or minutes > 59:
            raise ValueError("invalid UTC offset")
    stamp = datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)
    return stamp.isoformat(timespec="seconds").replace("+00:00", "Z")

def operation_hash(op):
    # #74/#128's proposed binding; terms is optional in the published vector.
    ref = {k: op[k] for k in ("operation_id", "revision", "summary", "expires_at")}
    if not all(isinstance(ref[k], str) and ref[k] for k in ("operation_id", "revision", "summary")):
        raise ValueError("invalid operation reference")
    if "terms" in op:
        if not isinstance(op["terms"], dict):
            raise ValueError("terms must be a JSON object")
        ref["terms"] = op["terms"]
    ref["expires_at"] = utc_whole_seconds(ref["expires_at"])
    return b64url(hashlib.sha256(canonical(ref).encode("utf-8")).digest())

def operation(amount, revision):
    return {"operation_id": "pay_synth1", "revision": revision,
            "summary": f"Send ${amount} to Northgate Builders.",
            "terms": {"payee": "Northgate Builders", "amount": {"amount": amount, "currency": "USD"}},
            "expires_at": "2026-12-29T21:00:00Z"}

class Verifier:
    """Test-company verifier with durable first-acceptance state.

    A check is bound to issuer, audience, account, nonce, operation and revision.
    The same already-accepted token returns an idempotent answer, not a new
    acceptance. This ledger records evidence only; it does not execute operations.
    Use a file DB for restart tests. A default :memory: DB is deliberately ephemeral.
    """
    def __init__(self, db=":memory:", *, aud=COMPANY, sub=ACCOUNT, iss=ISSUER,
                 nonce=NONCE, requested_at=REQUESTED_AT, max_age=600,
                 public_key=PUBLIC_KEY):
        self.aud, self.sub, self.iss, self.nonce = aud, sub, iss, nonce
        self.requested_at, self.max_age = requested_at, max_age
        self.key = serialization.load_pem_public_key(public_key)
        if not isinstance(self.key, ec.EllipticCurvePublicKey) or not isinstance(self.key.curve, ec.SECP256R1):
            raise ValueError("P-256 public key required")
        self.db = sqlite3.connect(db, timeout=5, isolation_level=None)
        self.db.execute("""CREATE TABLE IF NOT EXISTS accepted (
            check_key TEXT PRIMARY KEY, issuer TEXT NOT NULL, jti TEXT NOT NULL,
            digest TEXT NOT NULL, UNIQUE(issuer, jti))""")

    def close(self):
        self.db.close()

    def _profile_error(self, op, ev):
        # Do not silently accept a dual-binding profile without checking it.
        if any(k in ev for k in ("binding_profile", "action_reference_hash", "approval_record_digest")):
            return "unsupported evidence binding profile"
        return None

    def verify(self, op, token, now=NOW):
        try:
            if not isinstance(token, str) or len(token) > 16384:
                raise ValueError("invalid token")
            protected, payload, signature = token.split(".")
            if parse_json(unb64(protected)) != HEADER:
                return False, "untrusted signature header"
            raw = unb64(signature)
            if len(raw) != 64:
                raise ValueError("invalid ES256 signature length")
            der = encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
            self.key.verify(der, f"{protected}.{payload}".encode("ascii"), ec.ECDSA(hashes.SHA256()))
            ev = parse_json(unb64(payload))
            for field, expected, why in (
                ("iss", self.iss, "wrong issuer"), ("aud", self.aud, "wrong recipient"),
                ("sub", self.sub, "wrong account"), ("nonce", self.nonce, "nonce mismatch"),
                ("operation_id", op["operation_id"], "operation_id mismatch"),
                ("revision", op["revision"], "revision mismatch"),
                ("operation_hash", operation_hash(op), "operation_hash mismatch"),
            ):
                if ev.get(field) != expected:
                    return False, why
            # Intentionally a synthetic test-only verifier: never claims real assurance.
            if ev.get("mock") is not True:
                return False, "test evidence marker required"
            answer = ev.get("answer")
            if not isinstance(answer, dict) or answer.get("outcome") != "yes":
                return False, "not an affirmative answer"
            profile_error = self._profile_error(op, ev)
            if profile_error:
                return False, profile_error
            iat, jti = ev.get("iat"), ev.get("jti")
            if type(iat) is not int or not isinstance(jti, str) or not jti:
                raise ValueError("invalid iat or jti")
            expiry = int(datetime.fromisoformat(utc_whole_seconds(op["expires_at"])).timestamp())
            key = canonical([self.iss, self.aud, self.sub, self.nonce,
                             op["operation_id"], op["revision"]])
            digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        except InvalidSignature:
            return False, "bad signature"
        except (TypeError, ValueError, KeyError, OverflowError):
            return False, "malformed evidence or operation"

        # Atomic check + record. Duplicate lookup precedes freshness checks because
        # first acceptance is time-limited; exact redelivery is only an acknowledgement.
        try:
            self.db.execute("BEGIN IMMEDIATE")
            old = self.db.execute("SELECT jti,digest FROM accepted WHERE check_key=?", (key,)).fetchone()
            if old is not None:
                if old == (jti, digest):
                    return True, "duplicate: previously accepted; no new acceptance"
                return False, "different evidence after first acceptance"
            if self.db.execute("SELECT 1 FROM accepted WHERE issuer=? AND jti=?", (self.iss, jti)).fetchone():
                return False, "jti already used for another check"
            if now > expiry:
                return False, "operation expired"
            if iat >= expiry:
                return False, "evidence issued at or after expiry"
            if iat > now + SKEW:
                return False, "iat in future"
            if iat < self.requested_at - SKEW:
                return False, "iat before request"
            if now - iat > self.max_age:
                return False, "evidence too old (max_age)"
            self.db.execute("INSERT INTO accepted VALUES (?,?,?,?)", (key, self.iss, jti, digest))
            self.db.commit()
            return True, "accepted: exact revision, recipient, account and fresh challenge"
        except sqlite3.Error:
            return False, "acceptance store unavailable"
        finally:
            if self.db.in_transaction:
                self.db.rollback()

def main():
    # The signing helper is imported only for the self-contained synthetic demo.
    from fixture_signer import issue_evidence
    op1250 = operation("12.50", "rev_1")
    op14 = operation("14.00", "rev_2")
    ev = issue_evidence(op1250)
    print(json.dumps({"operation_approved": op1250, "operation_hash": operation_hash(op1250),
                      "evidence": ev, "operation_changed": op14,
                      "changed_hash": operation_hash(op14)}, indent=2))
    if "--json" in sys.argv:
        return
    for name, op, token, now in [
        ("valid $12.50", op1250, ev, NOW),
        ("$14 with old $12.50 evidence", op14, ev, NOW),
        ("$14 with same revision", operation("14.00", "rev_1"), ev, NOW),
        ("wrong recipient", op1250, issue_evidence(op1250, aud=OTHER_COMPANY), NOW),
        ("signed refusal", op1250, issue_evidence(op1250, answer={"outcome": "no"}), NOW),
        ("wrong account", op1250, issue_evidence(op1250, sub="acct_other"), NOW),
        ("wrong issuer", op1250, issue_evidence(op1250, iss="https://other.example"), NOW),
    ]:
        v = Verifier()
        try:
            ok, why = v.verify(op, token, now)
            print(f"{'PASS' if ok else 'REJECT'}  {name}: {why}")
        finally:
            v.close()
    v = Verifier(requested_at=NOW-4000)
    print("REJECT expired evidence:", v.verify(op1250, issue_evidence(op1250, iat=NOW-601)))
    print("PASS first / duplicate / distinct:", v.verify(op1250, ev),
          v.verify(op1250, ev), v.verify(op1250, issue_evidence(op1250, jti="att_synth2")))
    v.close()

if __name__ == "__main__":
    main()
