# Approval evidence reference demo

A small offline experiment for the Personal Agent Protocol (Poppy)
discussion on [approval assurance #74](https://github.com/personal-agent-protocol/personal-agent-protocol/issues/74)
and [revision binding #128](https://github.com/personal-agent-protocol/personal-agent-protocol/issues/128).

**Synthetic research fixture only.** No payment, real user approval,
operation execution, service integration, or claim of Poppy conformance.
All operation/account/issuer/key data are fictional or public test values.

## What it demonstrates

A Company proposes a $12.50 fictional operation. A mock approval verifier
checks an ES256 test signature, operation identity, revision, proposed
operation-reference digest, recipient/account, nonce and freshness. The
same evidence is rejected if the amount changes to $14, even if the
revision is erroneously reused. The published reference-hash example in
#74 matches exactly.

The second exercise models a fresh synthetic approval with two distinct
references: the Poppy operation hash and an approval service's own
illustrative action digest. It records the simulated answer before
signing both references and rejects mismatches or downgrade to the basic
profile. The private test key is intentionally known, so its signature
is useful only to check mechanics. It authenticates no real issuer or
person. Both exercises use a pinned public fixture key for verification.

## Try it

Python 3 with the pinned cryptography dependency:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --only-binary=:all: --require-hashes --no-deps -r requirements.txt
python -m pip check
python example.py
python fresh_binding.py
python tools/check.py
python -O tools/check.py
```

The commands run offline after dependency installation. The generated
examples and a normalized test transcript are included. The local
checks replay both examples and the recorded transcript exactly (elapsed
test time excluded), check SHA256SUMS and reject unexpected Python
socket/DNS calls during fixture replay. The fixture signer uses an openly
known P-256 scalar, so deterministic signatures are reproducible. Never
use these keys, identifiers, nonce values or trust configuration for
anything real.

## Scope

- The proposed #74 digest uses an RFC 8785-compatible restricted JSON
  subset, not a full JCS implementation; floats and out-of-range
  integers are refused. Operation expiry is normalized to UTC whole
  seconds and nonzero fractional seconds are refused.
- The local action digest is an illustrative independent-service
  reference, not a wire standard or a substitute for the operation hash.
- The fixture issuer records a scripted yes/no/unsure in a local SQLite
  store. A yes is committed before signing. It is not a real owner
  authentication surface, policy or mandate engine.
- The Company-side verifier records acceptance atomically. It acknowledges
  an exact already-accepted token without another acceptance, rejects a
  different attestation for that check, and supports file-backed restart
  tests. It does not execute operations or guarantee payment idempotence.
- Neither example asserts independent live-person, account-holder,
  absence-of-coercion or display assurance. No third-party peer has been
  tested. Fresh-binding output explicitly says NOT_AUTHORIZED for real
  transactions.

## Discussion question

[Operations v3](https://personalagentprotocol.org/docs/1.0/extensions/operations)
allows a summary to be reworded without changing the revision. The
reference-hash proposal in #74 covers the summary and freezes it within
an evidence-bound revision. What should a Company do if only the summary
changes? The test shows the digest changes even when the structured
terms do not. Separately, could a trusted approval service include its
own action reference alongside the Company reference in its signed
attestation without disclosing the full owner's mandate?

## Verification

See the local test transcript. This is a discussion fixture, not a
specification, audited security product, or production-ready library.

## Maintenance and distribution

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md) and
[RELEASING.md](RELEASING.md). This is a private-review artifact; the
owner must confirm distribution rights and separately approve public
release and any upstream feedback. The upstream protocol accepts issue discussion
and uses separate contribution and feedback license terms. No public
contribution, conformance validation or hosted CI result is claimed.

## License

This standalone demo is licensed under [Apache License 2.0](LICENSE).
The protocol name identifies the subject of this experiment, not an affiliation or endorsement.
