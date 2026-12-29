"""New mock approval recorded for two exact references; not real authority.

Uses only a new, fictional approval challenge. The synthetic
issuer records a simulated yes before signing; the Company checks both
references against its own operation. No payment, user identity, actual
mandate, provider integration, or production approval-service implementation.
"""
import hashlib
import json
import sqlite3
import sys
from datetime import datetime

from example import (Verifier, canonical, operation_hash, utc_whole_seconds,
                     COMPANY, ACCOUNT, ISSUER, NONCE, NOW, REQUESTED_AT)
from fixture_signer import sign_evidence
from action_reference import terms_to_action, action_reference_hash

PROFILE = "synthetic-dual-reference-v1"

def fresh_operation(amount="12.50", revision="fresh_rev1"):
    return {
        "operation_id": "fresh_mock_order", "revision": revision,
        "summary": f"Buy USD {amount} of paper from staples.example.",
        "terms":{"agent_id":"agent-1","category":"office_supplies",
                 "counterparty":"staples.example","description":"paper",
                 "amount":{"amount":amount,"currency":"USD"}},
        "expires_at":"2026-12-29T16:05:00Z",
    }

def references(op):
    return {"operation_hash":operation_hash(op),
            "action_reference_hash":action_reference_hash(terms_to_action(op["terms"]))}

def digest(record):
    return hashlib.sha256(canonical(record).encode("utf-8")).hexdigest()

def expiry(op):
    return int(datetime.fromisoformat(utc_whole_seconds(op["expires_at"])).timestamp())

def record_from_claims(ev):
    # No full owner mandate/account history is disclosed. This digest commits
    # to the fixture record; a service signature is not independent user proof.
    return {k: ev[k] for k in (
        "binding_profile","iss","aud","sub","nonce","operation_id","revision",
        "operation_hash","action_reference_hash","requested_at","expires_at",
        "iat","answer","mock"
    )}

class MockIssuer:
    """Synthetic approval fixture. The caller plays both Company and owner.
    DB records the request and answer immutably before token issuance.
    A persisted yes can be retried to recover the same deterministic token.
    """
    def __init__(self, db=":memory:"):
        self.db=sqlite3.connect(db)
        self.db.execute("""CREATE TABLE IF NOT EXISTS requests(
            nonce TEXT PRIMARY KEY, request_json TEXT NOT NULL, answer_json TEXT)""")

    def close(self):
        self.db.close()

    def prepare(self, op, nonce=NONCE, requested_at=REQUESTED_AT, aud=COMPANY, sub=ACCOUNT):
        if not isinstance(nonce,str) or not nonce or type(requested_at) is not int or requested_at>=expiry(op):
            raise ValueError("invalid challenge")
        request=dict(references(op), binding_profile=PROFILE, iss=ISSUER, aud=aud,
                     sub=sub, nonce=nonce, operation_id=op["operation_id"],
                     revision=op["revision"],requested_at=requested_at,
                     expires_at=utc_whole_seconds(op["expires_at"]),mock=True)
        with self.db:
            self.db.execute("INSERT OR IGNORE INTO requests VALUES(?,?,NULL)",
                            (nonce,canonical(request)))
            row=self.db.execute("SELECT request_json FROM requests WHERE nonce=?",(nonce,)).fetchone()
            if row[0]!=canonical(request):
                raise ValueError("challenge already bound to different request")
        return request

    def record_answer(self, nonce, shown_op, answer, approved_at=NOW):
        if answer not in ("yes","no","unsure") or type(approved_at) is not int:
            raise ValueError("invalid mock answer")
        # Transaction prevents concurrent re-answer from replacing the decision.
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            row=self.db.execute("SELECT request_json,answer_json FROM requests WHERE nonce=?",(nonce,)).fetchone()
            if row is None:
                raise ValueError("challenge not found")
            request=json.loads(row[0]); refs=references(shown_op)
            if any(request[k]!=refs[k] for k in refs) or shown_op["operation_id"]!=request["operation_id"] or shown_op["revision"]!=request["revision"]:
                raise ValueError("displayed operation changed; obtain a new answer")
            if not request["requested_at"]<=approved_at<expiry(shown_op):
                raise ValueError("mock answer outside request window")
            rec=dict(request,iat=approved_at,answer={"outcome":answer})
            encoded=canonical(rec)
            if row[1] is not None and row[1]!=encoded:
                raise ValueError("answer already recorded for challenge")
            if row[1] is None:
                self.db.execute("UPDATE requests SET answer_json=? WHERE nonce=?",(encoded,nonce))
        return rec

    def issue(self, nonce, now=NOW):
        row=self.db.execute("SELECT answer_json FROM requests WHERE nonce=?",(nonce,)).fetchone()
        if row is None or row[0] is None:
            raise ValueError("no recorded mock approval")
        rec=json.loads(row[0])
        if rec["answer"]["outcome"]!="yes":
            raise ValueError("recorded answer is not approval")
        if not rec["iat"]<=now<int(datetime.fromisoformat(rec["expires_at"]).timestamp()) or now-rec["iat"]>600:
            raise ValueError("recorded mock approval no longer fresh")
        proof=digest(rec)
        return sign_evidence(dict(rec,approval_record_digest=proof,jti="mock_"+proof))

class DualBoundVerifier(Verifier):
    """Company-side checks known binding profile against authoritative op."""
    def _profile_error(self, op, ev):
        if ev.get("binding_profile")!=PROFILE:
            return "dual-reference profile required"
        if ev.get("action_reference_hash")!=references(op)["action_reference_hash"]:
            return "approval-service action hash mismatch"
        if ev.get("requested_at")!=self.requested_at:
            return "signed request time mismatch"
        if ev.get("expires_at")!=utc_whole_seconds(op["expires_at"]):
            return "signed expiry mismatch"
        if type(ev.get("iat")) is not int or ev["iat"]<self.requested_at:
            return "approval predates request"
        proof=digest(record_from_claims(ev))
        if ev.get("approval_record_digest")!=proof or ev.get("jti")!="mock_"+proof:
            return "approval record digest mismatch"
        return None

def main():
    op=fresh_operation()
    service=MockIssuer()
    company=DualBoundVerifier()
    try:
        request=service.prepare(op)
        record=service.record_answer(NONCE,op,"yes")
        token=service.issue(NONCE)
        ok,why=company.verify(op,token)
        changed=fresh_operation("14.00","fresh_rev2")
        new_ok,new_why=company.verify(changed,token)
        same_ok,same_why=company.verify(fresh_operation("14.00","fresh_rev1"),token)
        if not ok or new_ok or same_ok:
            raise RuntimeError("synthetic approval binding failed")
        print(json.dumps({"request":request,"mock_record":record,"signed_mock_token":token,
                          "original_verification":why,"changed_revision":new_why,
                          "changed_amount_same_revision":same_why,
                          "duplicate":company.verify(op,token)[1],
                          "authorization":"NOT_AUTHORIZED",
                          "note":"mock signature checks only; no real user approval or payment"},
                         indent=2,sort_keys=True))
    finally:
        service.close();company.close()

if __name__=="__main__":
    main()
