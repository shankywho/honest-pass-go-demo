# honest-pass Integrity Check

`honest-pass` is a zero-egress, deterministic Chainguard Checks gate designed to keep coding agents honest on pull requests.

It inspects pull request diffs with **no network egress** (`network:` omitted) using Python 3.13 stdlib analyzers only:

- **T01** — Deleted tests or test files
- **T02** — Skipped, disabled, or `.only`/`.todo` tests
- **T03** — Weakened or removed assertions
- **T04** — Swallowed errors or newly mocked system-under-test modules
- **C01** — Self-tampering with `.chainguard/` checks or weakened test/compiler configs

Copy `.chainguard/` into any repository to install `honest-pass` as a drop-in check.
