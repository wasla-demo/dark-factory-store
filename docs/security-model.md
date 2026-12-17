# Security model: what makes the judge out of reach, and what a deploy has to prove

Short version: the acceptance tests live in a repository the coding agent cannot authenticate to,
the gate runs on a machine the coding agent does not control, and the only way to a running system
is an image whose digest CI signed for a commit that is already on main.

Everything below was read back from the repository and the live settings on 2026-12-17, not
remembered. Where a number is a setting, it says where the setting lives.

## The three boundaries

### 1. Repository boundary

`dark-factory-holdout` is private, and its own Settings > Access page says what that means in
practice: **0 collaborators, only `@wasla-demo`**. The coding agent's credentials are a fine-grained
personal access token limited to `dark-factory-store`, so asking for the holdout repository answers
404, exactly as if it did not exist. There is no local trick around a 404: the object is not on the
disk to be found.

The store repository is public, and its access page names exactly one collaborator: `@qbizns`, the
owner's own personal account. That account is what makes "Require review from Code Owners" mean
something, because GitHub never lets an author approve their own pull request. It is **not** a
collaborator on the holdout repository, and that is deliberate: the person who approves a change to
the gate still cannot read the suite the change is judged by.

### 2. Secret boundary

CI needs to read the holdout repository, so it holds a second token, `HOLDOUT_TOKEN`, stored as an
Actions secret. Three properties make that different from a token in a file:

- **Write-only.** After you save it, GitHub never displays the value again. Not to you, not to a
  workflow, not through the API. `gh secret list` shows the name and the update time, nothing else.
- **Not given to untrusted runs.** A `pull_request` workflow triggered from a fork does not receive
  secrets at all. If someone opens a pull request from a fork, the gate fails at the holdout
  checkout, which is the correct outcome: fail closed.
- **Scoped and short.** Read-only on one repository, with an expiry you choose. If it leaks, the
  blast radius is "someone can read my acceptance tests".

The job that holds it runs no code from the pull request. `gate-build` builds and checks the image
and never sees the token; `gate-holdout` holds the token and runs the private suite against the
image `gate-build` produced. That split is why the gate is two jobs and an aggregator rather than
one job: the aggregator keeps the name `gates`, which is the name the branch rule requires.

#### What "verified" means, and what the gate does with it

Two scanners look for credentials in the history: gitleaks and TruffleHog. They are not
interchangeable, and the policy treats them differently on purpose.

- **gitleaks matches a pattern.** A regex says "this looks like a GitHub token". It never contacts
  GitHub, so it cannot tell a live credential from a string in a test fixture. Nothing it reports
  is verified, and the gate no longer claims otherwise: a gitleaks hit is always `verified: false`.
- **TruffleHog takes the candidate and asks the provider.** If GitHub answers that the token works,
  the hit is verified. It is the only thing in this gate that can produce a verified secret.

| what the scan found | verdict | can a suppression remove it? |
| --- | --- | --- |
| a secret the provider confirmed is live (TruffleHog, `Verified: true`) | **block**, always | no |
| a candidate nobody confirmed (any gitleaks hit, any unverified TruffleHog hit) | **warn** by default | yes, with an expiry and a reason |
| nothing | pass | - |

A repo that would rather stop on every pattern match sets `secrets.unverified_at_most` to `block`
in `security-policy.json`. That is stricter and noisier. The default is `warn` because an unverified
hit is a suspicion, and a gate that cries wolf on fixtures gets suppressed wholesale.

The cost of verification is worth stating plainly: TruffleHog sends each candidate credential to
the provider that issues it, so it is the one scanner here that keeps network access. It mounts the
checkout read-only and writes nothing.

### 3. Machine boundary

The gate runs on GitHub's runner, in a fresh container, from a clean checkout of the pull request.
It does not run on your laptop. So the agent's local environment, its shell history, its exported
variables, its ability to edit files on your disk, and its ability to edit the test files it can
see, all stop at the boundary of that job.

## The deploy path, and what it proves

A running system is reached in one of two ways, and neither one accepts a tag.

**The live site.** The git-based Coolify application deploys when `deploy.yml` runs on a push to
main. Before it calls Coolify it waits for both gates to have a *successful run for that exact
commit*, and it now also proves the commit is on main (below). The deploy runs in the `production`
environment, so anything configured there applies first. It then asks Coolify to deploy, polls the
deployment to `finished`, and the `probe` job reads `/health`, checks the commit the app reports,
and checks that `/.env`, `/.git/config`, `/.git/HEAD` and `/backup.sql` are not served.

**The attested digest.** Every push to main and every pull request builds the image, pushes it to
this repository's GHCR namespace, signs it keyless with cosign, attaches a provenance statement
naming the commit and the run, and then verifies its own signature with the identity pinned to this
workflow. The `deploy (digest)` job then points a separate Coolify resource at that digest:

| what | value |
| --- | --- |
| resource | `dark-factory-store-digest`, uuid `xyuptfi54bovyxdh0chb7zea` |
| where | project `n8n`, environment `production` (id 2), destination `coolify` |
| address | its own generated address only; the real domain stays with the git-based application |
| image name field | `ghcr.io/wasla-demo/dark-factory-store` |
| image tag field | `sha256-<64 hex characters>` |
| health check | Coolify's own override is **off**; the image's `HEALTHCHECK` decides |
| deploy call | `POST /api/v1/deploy` with `force: false` |
| success | status exactly `running:healthy`, then `200` from `<address>/health` |

Two details there are the whole story of a week of failures, so they are written down rather than
rediscovered. **A digest is not stored the way it is written in a Dockerfile.** Coolify keeps it in
the tag field as `sha256-<64 hex characters>` with the plain repository name beside it, and its own
documentation says so; an `@sha256:` suffix on the name and a bare hash in the tag are accepted with
a `200` and then have nothing to pull. **And a status that contains the word `unhealthy` is not
healthy.** The job used to match `running*healthy*`, which matched `running:unhealthy` and called an
unhealthy container up; it now requires exactly `running:healthy` and fails on any status that
mentions unhealthy. A gate that cannot tell those two apart is worse than no gate.

### Only a commit on main deploys

`deploy.yml` can also be dispatched by hand, and a dispatch can name any commit it likes. A commit
on a branch has a green `gates` run of its own, so "the gates passed for this sha" is a weaker claim
than "this sha is on main". The job therefore asks the compare API, before it waits for anything:
comparing main with the named commit, a commit that is already in main is `identical` or `behind`,
and its merge base is itself. `ahead`, `diverged`, or an answer that cannot be read stops the run.
A dispatch that names a branch commit now fails in seconds with that reason instead of deploying it.

## The attack this design does not stop

An agent that edits `.github/workflows/gates.yml` in the same pull request can change what the
check does. This repo makes that loud rather than silent:

- The workflow fails any pull request that touches `.gates/`, `.github/workflows/`, `.semgrep/`,
  `CODEOWNERS`, `pyproject.toml`, `requirements-dev.txt` or `.dockerignore` unless it carries the
  label `gate-change-approved`, which only someone with write access can add.
- `main` requires the check named `gates`. Delete the job and the required check never reports, so
  the pull request stays blocked forever. That fails closed, which is the property you want.
- But a job *renamed* to `gates` that runs nothing would report success. Nothing in a solo account
  prevents that, because whoever can write the workflow can write the check.

### What each piece is worth

1. **`CODEOWNERS`** names `@wasla-demo` and `@qbizns` as the owners of the gate paths. The file is
   not a control on its own: it does nothing until the branch rule "Require review from Code Owners"
   is on. That rule was **off** while the repository had one account with write access, because
   GitHub never lets an author approve their own pull request, so the rule would have blocked every
   gate change forever, the owner's own included. On 2026-12-17 a second identity (`qbizns`) was
   added as a collaborator, both accounts were named in the file, and then the rule was switched on,
   in that order: the file first, then the rule, because the rule would have blocked the change that
   makes it possible. Proven the same day: a pull request touching `.gates/` reported "Merging is
   blocked - Waiting on code owner review from qbizns", and was closed rather than approved.
2. **The workflow scan** (`zizmor` and `actionlint`, both pinned by image digest) reads the workflow
   files themselves and feeds its findings into the same policy layer as the other scanners. It
   catches the accidental version of the attack: an unpinned action, a permission grant wider than
   the job needs, an expression that carries attacker-controlled text into a shell, a workflow that
   does not parse. It does not catch a deliberate rewrite by someone with write access, because that
   person can edit the scanner's configuration in the same pull request. It raises the cost of a
   quiet change; it does not make one impossible.

What would actually close the gap, cheapest first:

| option | what it buys | what it costs |
| --- | --- | --- |
| Keep the `gate-change-approved` label as the control | Nothing against a determined author. It is a speed bump that puts the change in the pull request timeline | Already in place, costs nothing, stops accidents |
| A bot account with write access that approves only when a human tells it to | The same review requirement as a person, with a token instead of a login | The bot's token is a second credential that can write to the repository, so it has to be guarded like one |
| A second GitHub account added as a collaborator, then turn on "Require review from Code Owners" | The only real human gate: a second identity has to approve every change to the gate | A second account to keep alive, and every gate change waits for it |

The third row is now in place. The order was deliberate: the label was free and already there, the
bot would have been a credential to protect, and the second account is the only one that makes the
rule mean something.

## What main requires, as read back on 2026-12-17

`scripts/protect-main.sh` is the written copy of these settings, and it now applies them and reads
them back, failing when the repository and the script disagree:

- a pull request, with **0** required approvals (an author cannot approve their own work, and most
  days there is one person);
- **review from a code owner**, with stale approvals dismissed on push, and the conversation
  resolved before merging;
- **six required checks**: `gates`, `code (semgrep)`, `dependencies (trivy)`, `secrets (gitleaks)`,
  `policy (pass, warn, block)`, `publish findings (SARIF)`, with the branch required to be up to
  date before merging;
- admins included, no force push, no deletion of `main`, no linear-history requirement.

## Secrets hygiene that is enforced, not just documented

- `.env` is gitignored; `.env.example` carries placeholders only.
- The `secrets` gate stage scans every tracked file for private keys, GitHub tokens, AWS keys, API
  keys and hard-coded credential assignments, and fails the build on a hit.
- `ADMIN_TOKEN` comes from the environment. The default in `app/settings.py` is `dev-admin-token`,
  and the README says so. See `docs/decisions.md`: the live application's token is an open decision,
  written down and not changed.
- The holdout checkout uses `actions/checkout` with `token:`, so the token never appears in a
  command line, a URL in the log, or `.git/config` after the job.

## Reading a red holdout run

The acceptance suite lives in a repository this one cannot read, so the gate cannot
tell you what it asserted. It can tell you what changed, which is usually the
question you actually have. Every scenario in a run lands in one of four classes:

| class | what it means | what it costs you |
| --- | --- | --- |
| `REGRESSION` | it passed on main and fails on this pull request | you broke something that worked: look at the diff |
| `STILL_FAILING` | it did not pass on main and does not pass now | not yours to fix here, but the suite is not green |
| `FAIL_TO_PASS` | it did not pass on main and passes now | the evidence this change did something |
| `PASS_TO_PASS` | it passed on main and still passes | nothing: this is the floor holding |

"Passing on main" is `.gates/holdout-baseline.json`: the ids a run on main recorded,
with the commit and the date. It is a committed file, so widening it is a change to
the gate and needs the `gate-change-approved` label. A baseline that updates itself
is not a baseline, and a baseline nobody reviews is a rubber stamp.

The run prints the scenario id, its class, its outcome, its duration, and one of
four words for the failure: `assertion`, `connection`, `timeout`, `other`. It does
not print the test's source, its docstring, or the text of the assertion. The id
and the word are enough to know whether to look at your diff or at main. The
assertion text is the part that would hand the suite to whoever reads the log.

To record the baseline, dispatch the `gates` workflow on main with its
`record_holdout_baseline` input, which runs the private suite against the image and
uploads the file as an artifact; or, with the suite checked out locally, run:

```bash
python .gates/gates.py --only holdout --record-holdout-baseline
```

Either way the file is never committed by CI. Committing it is a gate change:
branch, commit, label, pull request.

## Reading a red mutation run

The mutation stage asks a different question from the test suite: not "do the tests pass" but
"would the tests notice if this line were wrong". It mutates the code the pull request changed and
counts how many mutants the suite killed.

- **Scope.** Only mutants whose function overlaps a line the change wrote under `app/`. mutmut runs
  over all of `app/` because its copy of the tree has to import, and the stage then scores the
  changed part. The whole run takes about twenty seconds on this repository.
- **A mutant with no name resolves to its module.** A function, a method or a class resolves to its
  own span; a module-level constant resolves to the assignment that defines it; a mutant on
  module-level code that mutmut could not name (an expression, a decorator, a bare call) resolves to
  the whole module, so the file's changed lines decide. Before this, an unnamed mutant was counted
  as out of scope and dropped, which let a changed module-level line score as if it had no mutants at
  all. The cost of the fallback is that a module-level survivor now counts against the floor.
- **Nothing to mutate** is a pass, and the run says so by name: "nothing to mutate: no changed
  lines under app/". It is a pass by scope, not by quality, and the output never lets the two look
  the same.
- **A survivor is named.** Every mutant that was not killed is printed with its id and its line,
  e.g. `not killed (survived): app.seed.x_seed_if_requested__mutmut_7  app/seed.py:5`, so the next
  step is a test to write, not a percentage to argue with.
- **The floor** is `mutation.floor_percent` in `.gates/security-policy.json`, 60% today. It lives in
  the policy file so changing it is a change to the gate and needs the label.
- **A mutant with no tests at all** counts against the score. Today all 18 of those are in
  `app/db.py::make_engine`, which no test reaches; the honest reading is that the line is untested,
  not that the mutation was clever.

## The decision layer has tests of its own

`.gates/policy.py` is the part of the gate people argue with, so `tests/test_gate_policy.py` pins it
without running a scanner: the two rules no policy file can reach (a verified secret blocks, a
CRITICAL with a published fix blocks, both even when a suppression names them), the ways a
suppression can be wrong (an unknown reason, an expiry past the ceiling, a fingerprint that is not
16 hex characters, a repeat), the identity rule (a fingerprint is a hash of the matched text, so it
survives a line moving and two findings with identical text in one file are told apart by a
counter), the OS-package cap and what it does not soften, and the report's verdict line.
