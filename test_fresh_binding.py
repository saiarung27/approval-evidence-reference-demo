import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from fresh_binding import *
from fixture_signer import issue_evidence, sign_evidence
from example import parse_json,unb64

class TestFreshBinding(unittest.TestCase):
    def setUp(self):
        self.op=fresh_operation()
        self.service=MockIssuer()
        self.addCleanup(self.service.close)
        self.service.prepare(self.op)
    def v(self, **kwargs):
        v=DualBoundVerifier(**kwargs);self.addCleanup(v.close);return v
    def token(self):
        self.service.record_answer(NONCE,self.op,"yes")
        return self.service.issue(NONCE)
    def body(self):
        return parse_json(unb64(self.token().split(".")[1]))
    def rejects(self, token, msg, op=None, **kwargs):
        ok,why=self.v(**kwargs).verify(self.op if op is None else op,token)
        self.assertFalse(ok); self.assertIn(msg,why)
    def test_no_unsigned_or_unrecorded_approval(self):
        with self.assertRaisesRegex(ValueError,"no recorded"):
            self.service.issue(NONCE)
    def test_correct_fresh_mock_record(self):
        token=self.token();v=self.v()
        self.assertTrue(v.verify(self.op,token)[0])
        self.assertIn("duplicate",v.verify(self.op,token)[1])
        self.assertEqual(v.db.execute("select count(*) from accepted").fetchone(),(1,))
    def test_new_revision_and_bad_reused_revision(self):
        token=self.token()
        self.rejects(token,"revision mismatch",fresh_operation("14.00","fresh_rev2"))
        self.rejects(token,"operation_hash mismatch",fresh_operation("14.00","fresh_rev1"))
    def test_changed_action_reference_signed_but_rejected(self):
        body=self.body();body["action_reference_hash"]="0"*64
        self.rejects(sign_evidence(body),"approval-service action hash mismatch")
    def test_different_record_digest_signed_but_rejected(self):
        body=self.body();body["approval_record_digest"]="0"*64
        self.rejects(sign_evidence(body),"record digest mismatch")
    def test_legacy_profile_cannot_be_promoted(self):
        self.rejects(issue_evidence(self.op),"dual-reference profile required")
    def test_no_legacy_downgrade(self):
        v=Verifier();self.addCleanup(v.close)
        self.assertEqual(v.verify(self.op,self.token()),(False,"unsupported evidence binding profile"))
    def test_changed_display_not_recorded(self):
        with self.assertRaisesRegex(ValueError,"displayed operation changed"):
            self.service.record_answer(NONCE,fresh_operation("14.00","fresh_rev1"),"yes")
        with self.assertRaisesRegex(ValueError,"no recorded"):
            self.service.issue(NONCE)
    def test_challenge_cannot_be_rebound(self):
        with self.assertRaisesRegex(ValueError,"challenge already bound"):
            self.service.prepare(fresh_operation("14.00","fresh_rev2"))
    def test_denied_and_unsure_no_token(self):
        for answer in ("no","unsure"):
            service=MockIssuer();self.addCleanup(service.close)
            service.prepare(self.op)
            service.record_answer(NONCE,self.op,answer)
            with self.assertRaisesRegex(ValueError,"not approval"): service.issue(NONCE)
            with self.assertRaisesRegex(ValueError,"already recorded"): service.record_answer(NONCE,self.op,"yes")
    def test_old_answer_or_expired(self):
        with self.assertRaisesRegex(ValueError,"outside request window"):
            self.service.record_answer(NONCE,self.op,"yes",REQUESTED_AT-1)
        with self.assertRaisesRegex(ValueError,"outside request window"):
            self.service.record_answer(NONCE,self.op,"yes",expiry(self.op))
        self.token()
        with self.assertRaisesRegex(ValueError,"no longer fresh"):
            self.service.issue(NONCE,expiry(self.op))
    def test_signature_failure_preserves_record_and_retry(self):
        self.service.record_answer(NONCE,self.op,"yes")
        with patch("fresh_binding.sign_evidence",side_effect=RuntimeError("synthetic failure")):
            with self.assertRaisesRegex(RuntimeError,"synthetic failure"):
                self.service.issue(NONCE)
        self.assertEqual(self.service.issue(NONCE),self.service.issue(NONCE))
        with self.assertRaisesRegex(ValueError,"already recorded"):
            self.service.record_answer(NONCE,self.op,"no")
    def test_restart_reissues_same_record(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"mock.db";s=MockIssuer(p)
            s.prepare(self.op);s.record_answer(NONCE,self.op,"yes");original=s.issue(NONCE);s.close()
            s=MockIssuer(p)
            try:self.assertEqual(s.issue(NONCE),original)
            finally:s.close()
    def test_signed_wrong_request_time(self):
        body=self.body();body["requested_at"]=REQUESTED_AT-1
        self.rejects(sign_evidence(body),"signed request time mismatch")
    def test_wrong_recipient_account_nonce(self):
        for field,value,msg in (("aud","https://other.example","wrong recipient"),
                                ("sub","different","wrong account"),("nonce","different","nonce mismatch")):
            with self.subTest(field=field):
                body=self.body();body[field]=value
                self.rejects(sign_evidence(body),msg)
    def test_missing_signed_expiry_or_profile(self):
        body=self.body();body.pop("expires_at")
        self.rejects(sign_evidence(body),"signed expiry mismatch")
        body=self.body();body.pop("binding_profile")
        self.rejects(sign_evidence(body),"dual-reference profile required")

if __name__=="__main__":
    unittest.main(verbosity=2)
