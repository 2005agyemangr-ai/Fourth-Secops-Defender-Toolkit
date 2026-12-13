# Security Policy

## Supported versions
Only the latest commit on `main` is maintained.

## Reporting a vulnerability
Please **do not** open a public issue for security problems. Use GitHub's private
reporting instead: *Security tab -> Report a vulnerability*. You can expect an
acknowledgement within a few days.

## Scope note
Files under `ci-security-tools/examples/` are intentionally insecure demo material, and the
`*insecure*` / `*sample*` files in the project `samples/` folders contain deliberately risky
configuration or fake attack indicators (all fictional, using documentation IP ranges and
`example.*` domains). Detection tools in this repo never contact the systems they analyse.
None of this is a vulnerability.
