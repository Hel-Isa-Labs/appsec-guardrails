# Control catalog

| ID | Control | Tool / rule | Tier | Evidence |
|---|---|---|---|---|
| AS-01 | No secrets committed | gitleaks on PR commit range | all | `appsec-gate / secrets` job log |
| AS-02 | Static analysis on every PR | Semgrep `p/default` | all | SARIF in Security > Code scanning (category `semgrep`) |
| AS-03 | No known-vulnerable dependencies | OSV-Scanner | all | `appsec-gate / dependencies` job log |
| AS-04 | Secure infrastructure config | Trivy `config`, HIGH+ fails | all | `appsec-gate / iac` job log |
| AS-05 | Security checks cannot be skipped | ruleset requires `appsec-gate / result` | all | ruleset `appsec-baseline` |
| AS-06 | Changes go through PRs | ruleset `pull_request`, no force push, no deletion | all | ruleset `appsec-baseline` |
| AS-07 | Commit provenance | PR-only + squash-only: every commit on main is created and signed by GitHub | all | Verified badge on main commits |
| AS-08 | Deep semantic analysis | CodeQL default setup + `code_scanning` rule | flagship | ruleset `appsec-flagship`, Security tab |
| AS-09 | Guardrails don't drift | nightly `sync.yml` | all | `drift` issues in this repo |
| AS-10 | Exceptions are time-boxed | `catalog.yaml` exceptions, max 180 days | all | `validate.py`, sync report |
| AS-11 | Secrets blocked before they land | secret scanning + push protection (catalog `security`) | all | sync report |
| AS-12 | Known-vulnerable dependencies flagged and patched | Dependabot alerts + security updates | all | Security tab, Dependabot PRs |
| AS-13 | Researchers can report privately | private vulnerability reporting | all | Security tab > Advisories |
