# certwright engineering guide

Write repository material, diagnostics, commits and task briefs in American English. Read
AGENTS.local.md if present. It is optional local guidance, excluded from the public tree. Local
instructions and research stay out of public artifacts.

## Boundaries

The design targets ACME for DNS identifiers. The workspace is under development. The caller owns
persistence, authorization to send, account custody, DNS, CSR signing, trust decisions and
scheduling. Keep the public crate and its examples independent of any product or DNS SDK. Read
[the design](docs/design/README.md) before changing behavior. Treat planned capabilities as
unverified until there is evidence.

- Preserve exact signing targets and isolate providers and accounts. Validate restored references.
- One admission per exchange. Record dispatch before a possible write and acknowledge observed
  headers before consuming the body. Preserve uncertainty across cancellation.
- Allow an automatic signed retry only after a durable observer acknowledges definitive HTTP 400
  badNonce rejection. Use that response's valid fresh nonce, a new attempt, permit and signature
  under [the retry limits](docs/design/05-crypto-jose.md#52-replay-protection). A volatile observer
  cannot retry.
- Never put credentials, resource URLs, challenge values or remote error text in routine output. Use
  synthetic inputs. Keep network and parsing work bounded.
- Verify protocol decisions against primary sources. Cite the section at each wire constant and
  vector set. Record deviations, alternatives and migration costs in the design.
- Keep public signatures independent of dependency versions where possible. Use native async
  interfaces with Send futures. Make extensible enums non-exhaustive. No unsafe code or panics in
  the library. Document public items, fallible operations and cancellation points.

## Working agreements

The Cargo workspace is in dev/. The client belongs in dev/certwright and the independent test server
in dev/mock. Use workspace lints. As the public API lands, exercise it from integration tests in
dev/certwright/tests/ and dev/mock/tests/. Check versions and features before introducing
dependencies. Review the resolved graph and packaged contents. Never edit Cargo.lock by hand.

Run the checks in [TESTING.md](TESTING.md) after changes. Format Markdown, JSON and YAML with
Prettier and Rust with rustfmt. Preserve fixture bytes. Update design, compatibility evidence and
changelog alongside changes to behavior. Keep task notes in todo/ only while open. Use small
Conventional Commits and explicit paths. Do not publish, push, tag or use live accounts without
specific authorization. Report untested behavior and unresolved assumptions explicitly.

## Commit attribution

Keep the maintainer's configured Git identity as author and committer. Verify both before the first
commit in a checkout. Credit agents in the final trailer block, separated from the commit body by a
blank line.

- Every agent-created commit must credit the authoring agent. For Codex use
  `Co-Authored-By: OpenAI Codex <noreply@openai.com>`. Add one `Co-Authored-By` line per distinct
  contributor who wrote material included in that commit. Use established identities only.
- Credit independent reviews of the included work with one `Reviewed-By: <reviewer name>` line per
  reviewer. Use the recorded model name for an agent reviewer. If a review covered an earlier draft,
  state that scope in the commit body. Review credit records participation without implying approval
  of later edits.
- Keep each credit specific to the commit. Deduplicate repeated contributions, omit unrelated
  reviews and never invent email addresses. Recheck the trailers after an amend or squash with
  `git log -1 --format=%B | git interpret-trailers --parse`.
