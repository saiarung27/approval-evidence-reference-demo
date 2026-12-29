# Security policy

## Scope and trust boundaries

This is an offline, synthetic research demonstration, not a security
product, an authentication or authorization service, a payment executor,
or a conformant implementation of Personal Agent Protocol. Its signing key
is deliberately public and MUST NOT be trusted for a real issuer, account,
operation, approval, or payment. No live credentials are needed.

The prototype checks evidence mechanics, including revision binding,
recipient/account context, freshness and a local acceptance ledger. It does
not establish live-person presence, account ownership, what was displayed
to a real person, or settlement. A matching test fixture, signature or
ledger row is not authorization. Production use requires an independent
review of key provenance, trust registration, parser/resource limits,
identity, policy enforcement, storage and replay semantics.

## Reports

After private vulnerability reporting is enabled, use this repository's
Security → Report a vulnerability button. If unavailable, request a
private reporting channel in an issue without disclosing vulnerability
details. Include the affected revision, minimal fictional reproducer,
expected and observed behavior, and potential impact. Never include real
account details, keys, receipts, tokens or customer data. Do not test
third-party systems without their permission. No response time, bounty or
support commitment is promised.

Report vulnerabilities in the upstream protocol privately according to
its [SECURITY.md](https://github.com/personal-agent-protocol/personal-agent-protocol/blob/main/SECURITY.md),
not in a public issue or PR.
