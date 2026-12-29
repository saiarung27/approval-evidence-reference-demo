# Release and maintenance checklist

This checklist records required steps, not a certification or proof of
deployment. Keep the experiment private until the owner explicitly
approves the release and any upstream contribution.

## Distribution and privacy

- [ ] Confirm ownership and permission to distribute each file, including
  source, public reference vectors, documentation, generated transcripts
  and dependencies. The owner selected Apache-2.0 and LICENSE is included.
  Review further attribution or NOTICE obligations before publishing.
- [ ] Recheck the exact file allowlist and SHA256SUMS, including decoded
  JWT headers and claims, for private identities, credentials, internal
  paths, domains and implementation references. The signing key in this
  demo is intentionally public test material, not a usable production key.
  Review repository history, branches, tags, PRs, release artifacts and
  hosting profile/metadata separately before any visibility change.
- [ ] Confirm that public protocol links and fictional fixtures are
  accurate. Do not imply affiliation, protocol conformance, live
  deployment, independent validation or endorsement.

## Validation

- [ ] Run the source/fixture manifest and deterministic replay with
  `python tools/check.py` and `python -O tools/check.py`, using the
  hash-pinned dependencies in a clean virtual environment. Reject any
  fixture or transcript mismatch.
- [ ] Review the current protocol proposal, verify edge cases and the
  published #74 reference vector, and keep the independent illustrative
  action digest distinct from the proposed operation-reference hash.
- [ ] Run Bandit and pip-audit from the pinned audit dependencies;
  resolve or explicitly review reachable dependency advisories and
  relevant license obligations. No advisory check or local test suite
  can certify the prototype's security.
- [ ] Require independent review for claims of security, interoperable
  implementation or production use. The current artifact demonstrates
  only synthetic behavior under a deliberately limited trust model.

## Hosting (only after owner approval)

- [ ] Use a public release repository with no credentials or protected data.
  Enable private vulnerability reporting; confirm its actual report button.
  Enable dependency graph/alerts, secret scanning, and branch protections
  where available without paid services. Require review and successful
  tests before merge and prevent default-branch force pushes/deletions.
  If independent review is not available, document the limitation.
- [ ] The provided workflow uses read-only token permissions, full
  action commit SHAs, no retained checkout credentials, no secrets or
  uploaded artifacts, and standard hosted Linux runners. It skips private
  repositories, so a private-stage local pass is not evidence of hosted CI.
  Confirm hosted checks on the reviewed revision only after public release
  is authorized. Review action updates, dependency lockfile support and
  billing settings; do not require a hosted check while private.
- [ ] Publish release notes naming the exact revision, scope, dependencies,
  traceability and limitations if release is approved. The manifest
  detects byte changes, not origin authenticity; signed releases and
  provenance attestations are separate work if distributing binaries.

## Protocol proposal

- [ ] Re-read the current upstream issue(s) and
  [contribution terms](https://personalagentprotocol.org/license/contributions).
  Upstream requests issue discussion, not PRs. Submit only a specifically
  authorized comment/issue, after rights and license review. No upstream
  contribution or adoption has been made by this checklist.

References (guidance, not certification):
[GitHub secure Actions use](https://docs.github.com/en/actions/reference/security/secure-use),
[GitHub private vulnerability reporting](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/configure-vulnerability-reporting/configure-for-a-repository),
[OpenSSF Scorecard checks](https://github.com/ossf/scorecard/blob/main/docs/checks.md),
[protocol contribution guide](https://github.com/personal-agent-protocol/personal-agent-protocol/blob/main/CONTRIBUTING.md),
[protocol contribution terms](https://personalagentprotocol.org/license/contributions).
