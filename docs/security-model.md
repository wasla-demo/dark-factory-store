# Security model: what makes the judge out of reach

Short version: the acceptance tests live in a repository the coding agent cannot authenticate to,
and the gate runs on a machine the coding agent does not control.

## The three boundaries

### 1. Repository boundary

`dark-factory-holdout` is private and contains nothing but acceptance tests. The agent's
credentials are a fine-grained personal access token limited to `dark-factory-store`, with
`Contents: read/write` and `Pull requests: read/write`. Ask that token for the holdout repo and
GitHub answers 404, exactly as if the repo did not exist. There is no local trick around a 404:
the object is not on the disk to be found.

### 2. Secret boundary

CI needs to read the holdout repo, so it holds a second token, `HOLDOUT_TOKEN`, stored as an
Actions secret. Three properties make that different from a token in a file:

- **Write-only.** After you save it, GitHub never displays the value again. Not to you, not to a
  workflow, not through the API. `gh secret list` shows the name and the update time, nothing else.
- **Not given to untrusted runs.** A `pull_request` workflow triggered from a fork does not receive
  secrets at all. If someone opens a PR from a fork, the gate fails at the holdout checkout, which
  is the correct outcome: fail closed.
- **Scoped and short.** Read-only on one repository, with an expiry you choose. If it leaks, the
  blast radius is "someone can read my acceptance tests".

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
in `security-policy.json`. That is stricter and noisier. The default is `warn` because an
unverified hit is a suspicion, and a gate that cries wolf on fixtures gets suppressed wholesale.

The cost of verification is worth stating plainly: TruffleHog sends each candidate credential to
the provider that issues it, so it is the one scanner here that keeps network access. It mounts the
checkout read-only and writes nothing.

### 3. Machine boundary

The gate runs on GitHub's runner, in a fresh container, from a clean checkout of the PR. It does
not run on your laptop. So the agent's local environment, its shell history, its exported
variables, its ability to edit files on your disk, and its ability to edit the test files it can
see, all stop at the boundary of that job.

## The attack this design does not stop

An agent that edits `.github/workflows/gates.yml` in the same pull request can change what the
check does. This repo makes that loud rather than silent:

- The workflow fails any PR that touches `.gates/`, `.github/workflows/` or `CODEOWNERS`.
- `main` requires the check named `gates`. Delete the job and the required check never reports, so
  the PR stays blocked forever. That fails closed, which is the property you want.
- But a job *renamed* to `gates` that runs nothing would report success. Nothing in a solo account
  prevents that, because whoever can write the workflow can write the check.

### What was added on 2026-12-16, and what each piece is worth

Two things went in. Only one of them is a control GitHub enforces.

1. **`CODEOWNERS`** names `@wasla-demo` and `@qbizns` as the owners of `.gates/`,
   `.github/workflows/` and `CODEOWNERS` itself. A file is not a control on its own: it does nothing
   until the branch rule "Require review from Code Owners" is switched on. That rule was **off**
   while this repository had one account with write access, because GitHub never lets an author
   approve their own pull request, so the rule would have blocked every gate change forever, the
   owner's own included. On 2026-12-17 a second identity (`qbizns`) was added as a collaborator and
   both accounts were named here, in that order: the file first, then the rule, because the rule
   would have blocked the change that makes it possible. The rule is now **on**, together with
   "Dismiss stale pull request approvals when new commits are pushed". Proven the same day: a pull
   request touching `.gates/` reported "Merging is blocked - Waiting on code owner review from
   qbizns", and was closed rather than approved.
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

The order is deliberate. The label is free and already there. The bot is a credential to protect.
The second account is the only one that makes the rule mean something, and it is the one that costs
attention every time the gate changes.

## Secrets hygiene that is enforced, not just documented

- `.env` is gitignored; `.env.example` carries placeholders only.
- The `secrets` gate stage scans every tracked file for private keys, GitHub tokens, AWS keys, API
  keys and hard-coded credential assignments, and fails the build on a hit.
- `ADMIN_TOKEN` comes from the environment. The default `dev-admin-token` is for local use and the
  README says so.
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

To record the baseline, run the holdout stage on main with a green suite:

```bash
python .gates/gates.py --only holdout --record-holdout-baseline
```

That writes the file and stops. Committing it is a gate change: branch, commit,
label, pull request.

## Reading a red mutation run

The mutation stage asks a different question from the test suite: not "do the tests pass" but
"would the tests notice if this line were wrong". It mutates the code the pull request changed and
counts how many mutants the suite killed.

- **Scope.** Only mutants whose function overlaps a line the change wrote under `app/`. mutmut runs
  over all of `app/` because its copy of the tree has to import, and the stage then scores the
  changed part. The whole run takes about twenty seconds on this repository.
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
