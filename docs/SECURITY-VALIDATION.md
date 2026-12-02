# SDB-006E — Security validation

The target was `blacklabssecurity/Secure-Development-Template`. The
authenticated GitHub login was verified as `blacklabssecurity-dev`
(account ID `364151491`). The branch started from template `main` at
`58820eed31a88e04ec82b973e9053b147d200323`.

## Sandbox evidence

- **Owner-linked identity.** GitHub attributed the development PR to the
  owner, `blacklabssecurity`, who also merged it. This run failed to
  demonstrate owner isolation. An integration exercising the owner's
  effective authorization can share the owner's privileges. The PR records
  no separate connector merge attempt. [Sandbox PR #1](https://github.com/blacklabssecurity/Secure-Development-Sandbox/pull/1)
- **Separate development identity.** GitHub attributed the development PR
  to `blacklabssecurity-dev`. It published a documentation branch and
  opened a PR to `main`. The required baseline check succeeded for the
  PR head, and GitHub records `blacklabssecurity` as the merger. [Sandbox PR #2](https://github.com/blacklabssecurity/Secure-Development-Sandbox/pull/2) · [Baseline check](https://github.com/blacklabssecurity/Secure-Development-Sandbox/actions/runs/46976542610/job/143805515461)
- **Developer merge denial.** The sandbox test reported HTTP 405 for the
  development identity's merge attempt. The PR timeline confirms the
  later owner merge. The denial response is available here as a reported
  test outcome.
- **Direct update denial.** The sandbox test reported HTTP 409 for the
  development identity's direct update to `main`. The PR evidence
  does not include the raw response. A read-only GitHub check showed an
  active branch update restriction and separate pull-request and required
  status-check rules on sandbox `main`. [Sandbox branch rules](https://github.com/blacklabssecurity/Secure-Development-Sandbox/rules)

## Scope and limitations

The HTTP outcomes apply to the tested sandbox operations and identities.
HTTP status codes alone cannot identify the rejecting rule. SDB-006E
used read-only inspection of sandbox evidence. Live merge and direct
update attempts were outside the scope of this task.

Verify connector authorization independently of runtime network
restrictions. Sandbox PR #1 reports successful connector publication
after Git HTTPS returned a proxy 403. Network egress policy governs the
development shell, while GitHub evaluates connector actions using the
connector's effective identity and permissions.
[Sandbox PR #1](https://github.com/blacklabssecurity/Secure-Development-Sandbox/pull/1)

The local baseline validator checks tracked repository files, configuration
and whitespace. Effective GitHub authorization, bypass eligibility,
required-review enforcement, hosted checks and administrative settings
require separate verification. Sandbox results apply to the tested
configuration. Repositories adopting the template need their own
verification of effective permissions and protections.
