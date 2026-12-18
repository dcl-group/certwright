# External checks

No external runner exists. Do not contact a public CA from this scaffold. Production directories are
outside this testing plan. A staging account is a live account and requires explicit authorization
for each run. Select the account and test domains when preparing that run.

A future staging check requires a runnable client, a written scope, an isolated account, dedicated
test names, a request budget and a cleanup plan. Keep secrets outside the repository. Use an opt-in
workflow isolated from default CI. Stop on any scope or authorization mismatch. Never replay a live
order through a second client for comparison.

Record the environment, server build when known, client revision, feature selection, dialect,
outcomes, failures and cleanup in a [sanitized record](../docs/verification/README.md).
