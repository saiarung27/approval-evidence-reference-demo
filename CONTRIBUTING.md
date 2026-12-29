# Contribution and review guide

This repository is a standalone synthetic experiment, not the protocol
specification. Changes should use a reviewable branch and PR in this
repository, with a short problem statement, exact observed/expected
behavior, scoped changes and reproducible positive and negative tests.
Use only fictional operations and known public test keys. Do not add
live infrastructure, credentials, user data, external callbacks, or
production integration.

Use a Python virtual environment and the exact tested package lock:

```sh
python -m pip install --only-binary=:all: --require-hashes --no-deps -r requirements.txt
python -m pip check
python tools/check.py
python -O tools/check.py
```

The fixture and test transcript replay checks are the local gate. The
checked-in transcript normalizes elapsed test time only. When behavior
intentionally changes, review the resulting fixture and signed bytes,
regenerate the transcripts and manifest, and rerun both modes. Do not
silently edit evidence or weaken a negative test to make a check pass.

Install the separately locked audit dependencies in a disposable Python
3.12 virtual environment for the security checks:

```sh
python -m pip install --only-binary=:all: --require-hashes --no-deps -r requirements.txt -r requirements-audit.txt
python -m pip check
bandit -q example.py fresh_binding.py action_reference.py fixture_signer.py
pip-audit --disable-pip --require-hashes -r requirements.txt -r requirements-audit.txt
```

The advisory lookup uses public package advisories; fixture replay itself
does not need a network. Review any findings, package licenses and exact
tested versions before release. See SECURITY.md for private reporting.

## Upstream protocol feedback

Personal Agent Protocol's
[CONTRIBUTING.md](https://github.com/personal-agent-protocol/personal-agent-protocol/blob/main/CONTRIBUTING.md)
asks for issue discussion rather than specification PRs. A useful
contribution explains a concrete problem and reproducible edge case;
draft text can be offered in an issue comment. The specification authors
then decide on changes and attribution.

Before posting to [#74](https://github.com/personal-agent-protocol/personal-agent-protocol/issues/74)
or [#128](https://github.com/personal-agent-protocol/personal-agent-protocol/issues/128),
obtain the maintainer's authorization, check the current discussion,
and review the
[upstream contribution terms](https://personalagentprotocol.org/license/contributions).
Submitted code, specification text and documentation are subject to
Apache-2.0; voluntary feedback has a separate broad license permitting
commercial use and modification. Nothing here has been submitted upstream.

## Distribution status

The owner selected Apache License 2.0 for this standalone demo; see LICENSE.
Contributions to this repository are expected under the same license.
Before public distribution, review rights and any applicable attribution
and notice obligations for included material. See RELEASING.md.
This license selection does not authorize public release or upstream submission.
