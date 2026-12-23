# Security policy

## Report a vulnerability

For both `certwright` and `certwright-mock`, sign in to GitHub and open the
[private reporting form](https://github.com/dcl-group/certwright/security/advisories/new). You can
also select **Security → Advisories → Report a vulnerability** in `dcl-group/certwright`. Confirm
that the form is private and names this repository before entering any details. Use it if you are
unsure whether a bug has security implications.

Never use a public issue, pull request, discussion or comment to describe a vulnerability or ask for
a private contact.

## What to include

- Name the affected crate and version or commit. Mention relevant features, the Rust toolchain,
  operating system and transport if known.
- Explain the expected behavior, what happened and who could be affected.
- Include a minimal test with synthetic inputs if you have one. Use reserved names such as
  `example.org` and an isolated local peer. A partial report is welcome.

Keep private keys, account credentials, external account binding secrets, tokens, challenge values,
signed messages, real resource URLs, private hostnames and identifying certificate data out of the
report. Omit full logs, packet captures and configuration files. Replace sensitive values before
sharing a small excerpt. Do not exercise a live CA or another person's systems to demonstrate a
finding.

## Scope and support

The supported version of each crate is **0.1.0**. Reports about the current source tree, build
process or mock isolation are also welcome. Examples include an unapproved request, disclosure of
sensitive data or a repeated operation after interruption. See the
[threat model](docs/design/12-security.md).

Maintainers review reports privately, reproduce findings with synthetic inputs and coordinate
disclosure with the reporter. For a confirmed vulnerability, document the affected configurations,
mitigation and fix, and add a regression test. Keep identifying details out of any public advisory.
