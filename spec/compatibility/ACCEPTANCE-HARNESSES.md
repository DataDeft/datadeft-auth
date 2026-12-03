# 0.8 acceptance harnesses

Scope approved by the project owner after the three-PR proposal for PR #45.
The work is test and release evidence only, not new auth APIs, formats or
production routing. Keep the standalone demos unchanged by default.

| Feature question | Cross-server browser (two slices) | Live AWS smoke |
| --- | --- | --- |
| Problem | A rolling mixed-runtime deployment must complete a login and enforce a shared budget and revocation after a backend switch. | An Elixir deployment must sign and send real AWS requests using temporary credentials and load rotation documents. |
| Existing | Rust/Elixir vectors, mixed DynamoDB Local races, separate Axum and Bandit demos, and the shared browser worker. | Signed loopback DynamoDB tests and injected SES/Secrets Manager transport tests. |
| Gap | Those checks do not exercise real browser cookies, origin checks or form state crossing Axum and Bandit. | Injected transport does not prove deployed TLS, IAM, SES delivery or access to both Secrets Manager stages. |
| Smallest solution | One loopback test harness, one disposable DynamoDB Local table, existing HTTP handlers and worker, test-only fixture wiring. First prove Axum landing → Bandit confirmation; extend the same harness for reverse handoff, key rolling, proof exhaustion and logout. | One opt-in script and maintainer runbook invoking the production signed adapters against explicitly isolated resources. Do not create AWS infrastructure or introduce CI credentials. |
| Cost | Playwright and Docker use developer resources; fixtures and teardown stay local. No new production dependency or API. | The maintainer owns a sandbox, scoped short-lived credentials, a verified SES identity and controlled inbox. The script never prints keys, emails, cookies or provider payloads. |
| Proof | Chromium confirms one session both backends accept, denies replay, verifies old keys while allowed, sees one exhausted proof budget, and presents the pre-logout cookie to both to prove revocation. | Check signed DynamoDB writes and reads, both secret stages and verify-only rotation, and SES acceptance. A maintainer confirms receipt in the controlled inbox; no live acceptance credit without that run. |
