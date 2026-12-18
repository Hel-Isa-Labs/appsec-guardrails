# appsec-guardrails

One place that defines the security checks every pull request in my repositories must pass.
It works like a small internal developer platform: the **catalog** says which repos are governed
and at what tier, **reusable workflows** run the checks, and **rulesets as code** make the checks
mandatory. A nightly job finds and reports drift.

## How it fits together

| Piece | What it does |
|---|---|
| `catalog.yaml` | Every governed repo, its tier (`baseline` or `flagship`), stack, and time-boxed exceptions |
| `.github/workflows/gate.yml` | Reusable workflow: gitleaks (secrets), Semgrep (SAST, SARIF to code scanning), OSV-Scanner (dependencies), Trivy (IaC). Ends in one aggregator job, plus one PR summary comment |
| `gate/` | Gate logic: run each scanner on the PR and its merge-base (`run.sh`), decide what blocks (`evaluate.py`), triage (`triage.py`), PR comment (`report.py`). See [docs/v2.md](docs/v2.md) |
| `caller/appsec.yml` | The file each repo carries as `.github/workflows/appsec.yml` (gate pinned to a SHA, plus Dependabot auto-merge) |
| `rulesets/*.json` | Branch rulesets applied to each repo's default branch |
| `scripts/sync.py` | Applies rulesets and settings, checks preconditions, opens caller and pin-actions PRs, reports drift |
| `scripts/validate.py` | Offline checks on catalog and rulesets (runs in CI) |
| `.github/workflows/sync.yml` | Nightly drift check; manual `apply` mode; opens a `drift` issue |

## Design rules (each one fixes a real failure)

1. **One required check name: `appsec-gate / result`.** Scanners can be added or renamed without touching
   any ruleset. Previously, rulesets required job names that had changed, and PRs waited forever.
   `validate.py` rejects any other required check.
2. **No impossible rules.** `sync.py` only requires the gate once the caller exists on the default branch
   and the gate is passing there (so existing findings never block unrelated PRs),
   and only adds the CodeQL code scanning rule once code scanning is configured (flagship repos get
   CodeQL default setup turned on first). Previously, a repo required CodeQL results with no CodeQL.
3. **Merge without self-approval or bypass.** GitHub never lets an author approve their own PR, so for a
   single maintainer the rulesets require a PR and green checks with 0 approvals, and nobody is a
   bypass actor. Every change, including the owner's, goes through a PR.
4. **Versioned rollout.** Repos pin the gate to the commit SHA of the current tag (`v2`), written by sync.
   Changes are dogfooded on this repo's own CI, then the tag moves and sync opens caller PRs.
   Breaking changes ship as a new major tag.
5. **Exceptions are data.** Opt-outs live in `catalog.yaml` with reason, owner and an expiry of at most
   180 days. The gate reads them from `main` on every run; expired exceptions block again and show up as drift.
6. **Only new findings block (v2).** A PR is compared with its merge-base, so existing debt is reported
   but never blocks unrelated work. Dependency findings block only when a fixed version exists.

## Tiers

| Control | baseline | flagship |
|---|---|---|
| PR required (0 approvals, squash only, review threads resolved) | yes | yes |
| No force-push, no deletion of default branch, no bypass actors | yes | yes |
| Linear history | yes | yes |
| Commits on `main` signed | yes, by construction: squash merges are signed by GitHub | same |
| `appsec-gate / result` must pass (once the caller is merged) | yes | yes |
| Repo-specific checks from `extra_checks` in the catalog | per repo | per repo |
| CodeQL results (no high+ security alerts) | | yes |

Every governed repo also gets these GitHub security features, declared under `security:` in the catalog.
All of them are free on public repos:

| Feature | Level |
|---|---|
| Secret scanning + push protection | required |
| Dependabot alerts + security updates | required |
| Private vulnerability reporting | required |
| Secret scanning validity checks, non-provider patterns | best effort (on if the plan allows) |
| CodeQL default setup | flagship tier, when no CodeQL analysis exists yet |

`sync.py` replaces the hand-made `main-standard` rulesets (listed under `replaces` in the catalog)
once the catalog rulesets are live, and uploads a JSON backup of anything it deletes as a workflow artifact.
It also flags disabled workflows, because a disabled workflow never reports and blocks every PR that
requires its check.

## Onboarding a repo

1. Add it to `catalog.yaml`.
2. Run **sync** with mode `apply+callers` and the repo name. This opens a PR adding the caller
   and applies the rulesets (the gate check is required once that PR merges and the next sync runs).

New repos created from `repository-template` already include the caller.

## Setup

Fine-grained PATs have one resource owner, so sync uses one token per owner (`tokens` in `catalog.yaml`):

| Secret | Resource owner |
|---|---|
| `GUARDRAILS_TOKEN` | `hel-isa` (personal showcase repos) |
| `GUARDRAILS_ORG_TOKEN` | `Hel-Isa-Labs` (this platform and private repos) |

Each needs repository access to all of that owner's governed repos, with Administration, Contents,
Pull requests, Workflows and Code scanning alerts set to read/write.

## Organization (Hel-Isa-Labs, Team plan)

This platform lives in the `Hel-Isa-Labs` org. Public showcase repos stay on the personal account and
get per-repo rulesets from sync. For org repos, `rulesets/*.json` can become organization rulesets targeted by a custom property
(`tier`), and the gate becomes a **required workflow** in the ruleset, so it runs even if a repo
deletes its caller. `gate.yml` and the catalog stay the same.

See [docs/controls.md](docs/controls.md) for the control catalog.
