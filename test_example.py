import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from example import *
from fixture_signer import claims, issue_evidence, sign_evidence

class TestBinding(unittest.TestCase):
    def setUp(self):
        self.op = operation("12.50", "rev_1")
        self.ev = issue_evidence(self.op)
    def v(self, **kwargs):
        v = Verifier(**kwargs)
        self.addCleanup(v.close)
        return v
    def reject(self, token, msg, *, op=None, now=NOW, **kwargs):
        ok, why = self.v(**kwargs).verify(self.op if op is None else op, token, now)
        self.assertFalse(ok)
        self.assertIn(msg, why)
    def test_valid_1250_passes(self):
        self.assertTrue(self.v().verify(self.op, self.ev)[0])
    def test_14_with_old_evidence_rejected(self):
        self.reject(self.ev, "revision mismatch", op=operation("14.00", "rev_2"))
    def test_same_revision_amount_tamper_rejected_by_hash(self):
        self.reject(self.ev, "operation_hash mismatch", op=operation("14.00", "rev_1"))
    def test_wrong_recipient_rejected(self):
        self.reject(issue_evidence(self.op, aud=OTHER_COMPANY), "wrong recipient")
    def test_wrong_account(self):
        self.reject(issue_evidence(self.op, sub="acct_other"), "wrong account")
    def test_wrong_issuer(self):
        self.reject(issue_evidence(self.op, iss="https://other.example"), "wrong issuer")
    def test_wrong_operation(self):
        self.reject(issue_evidence(self.op, operation_id="other"), "operation_id mismatch")
    def test_signed_no_unsure_or_missing_answer_rejected(self):
        for answer in ({"outcome": "no"}, {"outcome": "unsure"}, None):
            with self.subTest(answer=answer):
                self.reject(issue_evidence(self.op, answer=answer), "not an affirmative answer")
    def test_missing_or_nonboolean_mock_marker_rejected(self):
        for mock in (None, False, 1):
            with self.subTest(mock=mock):
                self.reject(issue_evidence(self.op, mock=mock), "test evidence marker required")
    def test_expired_evidence_rejected(self):
        self.reject(issue_evidence(self.op, iat=NOW-601), "too old", requested_at=NOW-4000)
    def test_before_request_rejected(self):
        self.reject(issue_evidence(self.op, iat=REQUESTED_AT-31), "iat before request")
    def test_future_issued_rejected(self):
        self.reject(issue_evidence(self.op, iat=NOW+31), "iat in future")
    def test_invalid_iat_and_jti(self):
        for changes in ({"iat": True}, {"iat": "1798560000"}, {"jti": ""}, {"jti": None}):
            with self.subTest(changes=changes):
                self.reject(issue_evidence(self.op, **changes), "malformed")
    def test_operation_expired(self):
        expiry = int(datetime.fromisoformat(self.op["expires_at"]).timestamp())
        self.reject(self.ev, "operation expired", now=expiry+1)
    def test_issued_at_expiry_rejected(self):
        expiry = int(datetime.fromisoformat(self.op["expires_at"]).timestamp())
        self.reject(issue_evidence(self.op, iat=expiry), "at or after expiry", now=expiry)
    def test_duplicate_no_new_acceptance(self):
        v = self.v()
        self.assertTrue(v.verify(self.op, self.ev)[0])
        self.assertEqual(v.verify(self.op, self.ev), (True, "duplicate: previously accepted; no new acceptance"))
        self.assertEqual(v.db.execute("SELECT count(*) FROM accepted").fetchone(), (1,))
        # Idempotent delivery is not a new executable grant, even later.
        self.assertIn("duplicate", v.verify(self.op, self.ev, NOW+90000)[1])
    def test_different_jti_same_check_rejected(self):
        v = self.v()
        self.assertTrue(v.verify(self.op, self.ev)[0])
        self.assertEqual(v.verify(self.op, issue_evidence(self.op, jti="att_synth2")),
                         (False, "different evidence after first acceptance"))
    def test_same_jti_different_signed_bytes_rejected(self):
        v = self.v()
        self.assertTrue(v.verify(self.op, self.ev)[0])
        self.assertFalse(v.verify(self.op, issue_evidence(self.op, iat=NOW-1))[0])
    def test_jti_cannot_be_reused_on_another_check(self):
        with tempfile.TemporaryDirectory() as d:
            path = str(Path(d)/"ledger.db")
            v = Verifier(path)
            self.assertTrue(v.verify(self.op,self.ev)[0]); v.close()
            w = Verifier(path,nonce="other")
            try:
                self.assertEqual(w.verify(self.op,issue_evidence(self.op,nonce="other")),
                                 (False,"jti already used for another check"))
            finally:
                w.close()
    def test_restart_idempotence(self):
        with tempfile.TemporaryDirectory() as d:
            path = str(Path(d)/"ledger.db")
            v = Verifier(path)
            self.assertTrue(v.verify(self.op,self.ev)[0]);v.close()
            v = Verifier(path)
            try:
                self.assertIn("duplicate",v.verify(self.op,self.ev)[1])
                self.assertFalse(v.verify(self.op,issue_evidence(self.op,jti="other"))[0])
                self.assertEqual(v.db.execute("SELECT count(*) FROM accepted").fetchone(),(1,))
            finally: v.close()
    def test_two_concurrent_distinct_attestations_only_one_acceptance(self):
        with tempfile.TemporaryDirectory() as d:
            path=str(Path(d)/"ledger.db")
            Verifier(path).close()
            def run(token):
                v=Verifier(path)
                try: return v.verify(self.op,token)
                finally: v.close()
            with ThreadPoolExecutor(max_workers=2) as pool:
                results=list(pool.map(run,[self.ev,issue_evidence(self.op,jti="other")]))
            self.assertEqual(sum(ok for ok,_ in results),1)
    def test_wrong_nonce_and_tamper_rejected(self):
        self.reject(issue_evidence(self.op, nonce="n_other"), "nonce mismatch")
        head,payload,sig=self.ev.split(".")
        body=parse_json(unb64(payload)); body["operation_hash"]="tampered"
        self.reject(f"{head}.{b64url(canonical(body).encode())}.{sig}", "bad signature")
    def test_wrong_header(self):
        self.reject(sign_evidence(claims(self.op),dict(HEADER,alg="HS256")),"untrusted signature header")
    def test_unsigned_or_malformed(self):
        for token in ("", "abc.def.ghi.extra", self.ev.rsplit(".",1)[0]+"."):
            with self.subTest(token=token):
                self.reject(token,"malformed")
    def test_hash_stable_and_amount_sensitive(self):
        self.assertEqual(operation_hash(self.op), operation_hash(operation("12.50","rev_1")))
        self.assertNotEqual(operation_hash(self.op), operation_hash(operation("14.00","rev_1")))
    def test_summary_rewording_changes_hash(self):
        self.reject(self.ev,"operation_hash mismatch",op=dict(self.op,summary="Send USD 12.50 to Northgate Builders."))
    def test_published_issue_74_reference_vector(self):
        # https://github.com/personal-agent-protocol/personal-agent-protocol/issues/74
        reference={"operation_id":"pay_8Lm3","revision":"1791487800-Hq2Zr7Tn4Xw1",
                   "summary":"Add Northgate Builders (account ending 4417) as a payee and send them $4,800.00 today from checking account ending 0912.",
                   "expires_at":"2026-10-08T12:45:00-07:00"}
        expected="fUO4lcit8LvKJK4qyu-uKdVLC_PkSWzLkD0k0IcJeU4"
        self.assertEqual(operation_hash(reference), expected)
        self.assertEqual(operation_hash(dict(reference,expires_at="2026-10-08T19:45:00.000Z")),expected)
        self.assertNotEqual(operation_hash(dict(reference,terms={})),expected)
        with self.assertRaises(ValueError):
            operation_hash(dict(reference,expires_at="2026-10-08T19:45:00.001Z"))
    def test_restricted_canonical_json(self):
        self.assertEqual(canonical({"\U00010000":1,"\ue000":2}),'{"\U00010000":1,"\ue000":2}')
        for value in (1.5, 9007199254740992, "\ud800"):
            with self.subTest(value=repr(value)),self.assertRaises(ValueError):
                canonical(value)
    def test_duplicate_json_properties_refused(self):
        with self.assertRaises(ValueError):
            parse_json(b'{"iss":"a","iss":"b"}')

if __name__ == "__main__":
    unittest.main(verbosity=2)
