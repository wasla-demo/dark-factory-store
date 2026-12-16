# dark-factory-store

A deliberately small online store, and the shape of the loop that lets a coding agent work on
it all day without ever being trusted with the decision to ship.

Store: FastAPI + SQLAlchemy, SQLite by default (Postgres optional), products, cart, one checkout,
one payment method, an admin who adds products. About 1,200 lines including tests. The point is not
the store. The point is where the tests and the gate live.

---

## The loop as it runs now: GitHub builds, your server judges

There are two halves, and neither can do the other's job.

```
pull request
   │
   ├─ GitHub Actions (.github/workflows/judge.yml)
   │     build the image → push ghcr.io/<owner>/dark-factory-store:<sha>
   │     sign one JSON body with the shared secret → POST it → stop
   │
   └─ the judge (judge/, on your own server)
         verify the signature          unsigned or tampered: 401, nothing runs
         seen this sha before?         yes: return the stored result, run nothing
         docker pull <image>           by sha tag, never latest
         docker run                    no network, read-only, capped, killed on a timer
         run the private suite         second container, same netns, suite mounted read-only
         write report.json + summary.md
         POST the verdict              check run, or a commit status with a PAT:
                                       external-judge: success or failure
```

What changed and why it matters:

- **GitHub no longer decides anything.** Its only claim is "I built this commit". There is no test
  step, no suite, no verdict, and no way for a workflow to report success on the check that branch
  protection reads. That check is written by a machine the coding agent does not control.
- **The verdict is a check run named `external-judge`,** posted by the judge with `checks: write`
  (or a commit status of the same name, which is what a personal access token gets: GitHub refuses
  a PAT on the check-run endpoint).
  Branch protection requires it (`scripts/protect-main.sh`). A judge that cannot pull, cannot boot,
  cannot reach `/health`, or cannot run the suite posts a failure, so "could not check" never turns
  into "passed".
- **The six-stage gate still exists** as `.gates/gates.py`, and still runs by hand. It is how you
  check your own machine before pushing, and how you would run the whole thing with no server.
  What it no longer is: the thing that gates `main`.
- **The judge's code is not in the pull request's path.** It is deployed from your checkout, so an
  agent editing `judge/` in a pull request changes nothing until you deploy it.

`judge/README.md` is the deployment: what to install, the five values to provide and where each one
 goes, and the exact commands.

---

## Where everything physically lives

This is the part worth reading twice, because it is the whole design.

| Thing | Lives in | Who can read it | Who can change it |
| --- | --- | --- | --- |
| Store code, visible tests (`tests/`), gate runner (`.gates/gates.py`), workflow (`.github/workflows/judge.yml`) | this repo, on GitHub | anyone with repo access, including the coding agent | the coding agent, in a pull request |
| Acceptance tests (`tests/test_acceptance_*.py`) | **`dark-factory-holdout`, a separate PRIVATE repo** | only identities holding a token for it | you, by hand |
| The judge (`judge/`), the checkout of the private suite, every report | **your server**, not GitHub | you | you, by deploying |
| The verdict | a check run named `external-judge`, written by the judge | anyone who can read the PR | the judge, with `checks: write` |
| The shared secret that signs the webhook | repository secret `JUDGE_HMAC_SECRET` **and** `judge/.env` on your server | GitHub at run time; the judge at run time | you, in both places |
| The coding agent's own credentials | a fine-grained PAT scoped to **this repo only** | the agent, on your machine | you |

### Why a folder on your own disk is not hidden

You asked the right question, so here is the direct answer: a directory like `acceptance/` inside
your project is not a boundary at all. Claude Code runs as you, with your file permissions and
your shell. Anything you can `cat`, it can `cat`. Anything you can move, it can move. It also
reads your `.git` directory, your shell history and any token you exported into that shell. So a
"hidden" folder on disk is hidden only by convention, and convention is not a control: the same
model that is writing the feature is also deciding what to look at, and one `ls -R` ends it.

The separation in this repo is not a folder. It is **credentials plus a different machine**:

- The acceptance tests are in another repository, and the coding agent's token has no access to
  that repository. It cannot clone it, and it cannot read it in the GitHub UI.
- CI clones the holdout repo inside GitHub's runner, using a secret the agent never sees. Actions
  secrets are write-only: after you save one, GitHub will not show you the value again, and no
  workflow step can print it.
- The gate runs on GitHub's machine, not on yours. So the agent's local environment, its
  permissions, and whatever it has on disk do not reach the judge.

A folder can be deleted, edited, skipped or "temporarily" commented out by the same agent whose
work is being judged. A repository it cannot authenticate to cannot be touched at all, and a
check that runs on someone else's machine cannot be edited by the code it is checking.

---

## The six gates

`.gates/gates.py` runs six stages. No LLM anywhere: same input, same verdict, every time.

| # | stage | what it proves | how |
| --- | --- | --- | --- |
| 1 | `secrets` | no credential is committed, the holdout suite is not committed, `.holdout/` is gitignored | regex tripwires + `git ls-files` |
| 2 | `lint` | formatting and obvious mistakes | `ruff check` + `ruff format --check` |
| 3 | `types` | the annotations hold | `mypy` |
| 4 | `unit` | the visible tests pass | `pytest tests` |
| 5 | `build` | the image builds, the container boots, `/health` answers | `docker build`, `docker run -p <free port>:8000`, HTTP poll |
| 6 | `holdout` | the private acceptance suite passes against that container | `pytest .holdout/tests` with `STORE_BASE_URL` |

Two deliberate choices:

- **The acceptance suite is black box.** It imports nothing from this repo: no `TestClient`, no
  `app.main`, no database session. It is an HTTP client with a base URL, so it sees exactly what a
  shopper sees, it cannot be fooled by reaching into the app's own state, and it can run against
  anything that speaks the API. Test data is created through the public admin API with fresh SKUs,
  and every test uses its own cart id, so the suite never needs to reset a database. That is why
  stage 5 starts the container and stage 6 talks to it over a real port.
- **The holdout stage fails when the suite is missing.** It never skips. A skip is a green light
  an agent can give itself by deleting a folder, so the gate fails closed instead.
- **The gate exits non-zero on any failure and writes `.gates/report.json`**, so a local run leaves
  the same evidence a CI run used to: every stage, its exit code and its output. Nothing uploads it
  any more; it is a file on your machine.

### What runs when, and what it costs

On GitHub, a pull request now runs one job: build the image, push it to ghcr tagged with the commit
sha, sign and POST one webhook, stop. No tests, no suite, no container boot. That is a couple of
minutes of Actions time and no secrets that can read the private suite, because the workflow no
longer needs one: the judge holds the suite, not GitHub.

The judging happens on your server, in the judge. `judge/README.md` has the deployment; the short
version is one compose service, one runner image built once, and a checkout of the private suite.

Caching: `buildx` keeps the docker layers in the Actions cache (`--cache-from type=gha`), and
concurrency is per branch with `cancel-in-progress`, so pushing twice in a row cancels the first
run instead of paying for both.

Changing the gate, the judge or the workflow is a human act: the workflow fails any pull request
that touches `.gates/`, `.github/workflows/` or `judge/`, unless that pull request carries the
`gate-change-approved` label, which only someone with write access can add.

Run it locally:

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
git clone https://github.com/<owner>/dark-factory-holdout.git .holdout   # only if you have access
python .gates/gates.py                       # all six: builds the image, boots it, runs the suite over HTTP
python .gates/gates.py --only secrets,lint,types,unit   # no docker needed

# already have a store running? point the black-box suite at it
python .gates/gates.py --only holdout --base-url http://127.0.0.1:8000
```

---

## Live status: the webhook and `gate-status.json`

The gate reports itself while it runs, so a local run can be watched somewhere other than a
terminal. This is the gate's own feed, and it is still here for `python .gates/gates.py`; the
workflow no longer uploads anything, because the workflow no longer runs the gate. Two outputs,
every local run:

- **`.gates/gate-status.json`**, written on every path out of the gate, red or green.
- **The same events, POSTed one at a time** to `GATE_WEBHOOK_URL`, when that variable is set.

Best effort, on purpose. If the URL is unset, unreachable, slow (5 s timeout) or answers 500, the
gate prints `GATE webhook: ... (ignored)` on stderr and carries on. The feed cannot change a
verdict: a status pipe that can turn a green run red is worse than no status pipe.

### The event

One JSON object per POST, `content-type: application/json`:

```json
{
  "schema_version": 1,
  "event": "stage.end",
  "run_id": "gh-20234123456-1",
  "repo": "wasla-demo/dark-factory-store",
  "sha": "62e1a7c",
  "stage": "holdout",
  "status": "fail",
  "duration_ms": 41230,
  "failing_scenarios": [".holdout.tests.test_acceptance_cart::test_adding_twice_accumulates"],
  "timestamp": "2026-12-15T12:34:56Z",
  "run_url": "https://github.com/wasla-demo/dark-factory-store/actions/runs/20234123456"
}
```

| field | what it holds |
| --- | --- |
| `schema_version` | `1`. Bump it only if the shape changes. |
| `event` | `stage.start`, `stage.end` or `run.verdict`. |
| `run_id` | `gh-<run id>-<attempt>` on Actions, `local-<random>` off it. Identical in every event of one run, so it is the grouping key. |
| `repo` | `owner/name` from `GITHUB_REPOSITORY`, or `dark-factory-store` locally. |
| `sha` | the short commit sha the gate ran against. |
| `stage` | the stage name, `null` on the verdict event. |
| `status` | `running` on `stage.start`; `pass`, `fail` or `skipped` on `stage.end`; `pass` or `fail` on `run.verdict`. |
| `duration_ms` | that stage's wall clock in ms, `null` on start and on the verdict. |
| `failing_scenarios` | the holdout stage only, and only when it failed: the ids of the acceptance tests that failed. `[]` everywhere else. Never test bodies, assertion text or test output, which stay in the gate log. |
| `timestamp` | UTC, second precision. |
| `run_url` | link to the Actions run, `null` when the env vars are not there. |

A six-stage pull request run emits thirteen: `stage.start` and `stage.end` for each of the six,
then one `run.verdict`. A push to `main` runs four stages, so nine.

The scenario id is JUnit's own id for the test: module path, then the test name. It says which
scenario broke and nothing about what it asserted.

### `gate-status.json`

The same thing in one file: the envelope, the verdict, and every event in the order it happened.

```json
{
  "schema_version": 1,
  "run_id": "gh-20234123456-1",
  "repo": "wasla-demo/dark-factory-store",
  "sha": "62e1a7c",
  "run_url": "https://github.com/wasla-demo/dark-factory-store/actions/runs/20234123456",
  "verdict": "FAIL",
  "started_at": "2026-12-15T12:34:00Z",
  "finished_at": "2026-12-15T12:36:41Z",
  "webhook_configured": true,
  "events": [
    { "schema_version": 1, "event": "stage.start", "stage": "secrets", "status": "running", "...": "..." }
  ]
}
```

`verdict` is `PASS` only when every stage that ran passed, and a skipped stage is not a pass.

### Point it at an n8n Webhook node

The payload is plain JSON and nothing in it is GitHub-specific except `run_url`, so any endpoint
that takes a POST will do. n8n, since you run it yourself:

1. New workflow, add a **Webhook** node. HTTP Method `POST`, path `dark-factory-gate`, and set
   **Respond** to `Immediately`. The default (`When Last Node Finishes`) holds the request open
   for the whole workflow, and the gate only waits 5 s.
2. Activate the workflow and copy the production URL, `https://<your-n8n>/webhook/dark-factory-gate`
   (while you are still building it, the test URL `.../webhook-test/dark-factory-gate` also works).
3. GitHub, this repo: Settings > Secrets and variables > Actions > New repository secret, name
   `GATE_WEBHOOK_URL`, value that URL. Secrets are write-only and a fork's PR never sees them; the
   gate then runs with no feed, exactly as it does locally.
4. In n8n the event arrives as `$json.body`, so `{{ $json.body.event }}`, `{{ $json.body.run_id }}`,
   `{{ $json.body.status }}` are the fields you branch on. The gate sends no credentials, so keep
   the path hard to guess if the webhook is public.

Two shapes worth wiring first: group by `run_id`, order by `timestamp`, and plot `duration_ms` per
`stage` for a per-stage timeline; then one IF on `event = "run.verdict"` and `status = "fail"` for a
single alert per red run, carrying `run_url` and `failing_scenarios`.

Locally, the same thing against an n8n running on your machine:

```bash
GATE_WEBHOOK_URL=http://127.0.0.1:5678/webhook/dark-factory-gate \
  python .gates/gates.py --only secrets,lint,types,unit
```

---

## The demo pull request

`feature/cart-quantity` adds an explicit `quantity` to add-to-cart. The first commit passes all 23
visible tests and fails the judge: the acceptance suite catches that adding the same product twice
now overwrites the line instead of accumulating it, and that line totals stopped counting units.
The second commit fixes both. The `external-judge` check on that PR goes red, then green, and the
PR is left open for you to merge.

Read the judge's summary for the red run to see exactly which scenarios failed. That summary is the
argument for the whole design: the agent's own tests were green, and the thing that caught it was
a test it could not see.

---

## Run the store

```bash
docker compose up --build          # http://localhost:8000/docs
docker compose -f docker-compose.yml -f compose.postgres.yml up --build   # Postgres instead
```

```bash
curl -s localhost:8000/products
curl -s -X POST localhost:8000/cart/items -H 'content-type: application/json' \
     -d '{"product_id": 1, "quantity": 2}'
curl -s -X POST localhost:8000/orders/checkout -H 'content-type: application/json' \
     -d '{"card_token": "tok_ok_visa"}'
curl -s -X POST localhost:8000/admin/products -H 'content-type: application/json' \
     -H "X-Admin-Token: ${ADMIN_TOKEN:-dev-admin-token}" \
     -d '{"sku": "NEW-01", "name": "New thing", "price_cents": 500, "stock": 10}'
```

Payment is deterministic and offline: `tok_declined` always declines, any other token is approved
unless the amount exceeds `PAYMENT_MAX_CENTS`. That is what makes the acceptance suite able to test
the decline path without a payment provider.

---

## Copy the pattern into your project

1. **Two repos.** Your project, and `<project>-holdout`, private, containing only acceptance tests.
2. **Two tokens, two scopes.** A fine-grained PAT for the coding agent: contents and pull requests
   on the project repo, nothing else. A second token for the judge: checks on the project repo,
   plus read on the holdout checkout it keeps locally. Different tokens, different scopes. This is
   the load-bearing step; everything else is detail.
3. **The secret.** One HMAC secret, generated once and put in two places: the repository secret
   `JUDGE_HMAC_SECRET` and the judge's `.env`. It signs the one message between them. The judge
   never holds a credential that can read the private suite; the suite is checked out on the box.
4. **The gate.** Copy `.gates/gates.py` for local runs, and `judge/` for the machine that decides.
   Keep "missing holdout = fail" in both.
5. **The workflow.** Copy `.github/workflows/judge.yml`: build, push to ghcr by sha, sign, POST,
   stop. There is deliberately no verdict step in it.
6. **Protect main.** Require the `external-judge` check, require a pull request, no direct pushes,
   no force pushes. `scripts/protect-main.sh` does it.
7. **Give the agent a work order, not a goal.** "Make the check green" is the instruction. It can
   read the failing scenario ids; it cannot read the test.
8. **You merge.** That is the only step in the loop that a human keeps, and it is the point.

---

## What this does not protect you from

Being straight about the limits, because a loop you trust for the wrong reason is worse than none:

- **The agent can edit the workflow in the same PR.** The workflow refuses any PR that touches
  `.gates/`, `.github/workflows/` or `judge/` unless the PR carries the `gate-change-approved`
  label, and branch protection pins the check name, so deleting the workflow leaves the PR blocked.
  An agent that rewrites the workflow could still push an image whose contents are not the commit.
  Closing that needs a path ruleset with a second reviewer (a second GitHub account, or an org
  team). Solo, the honest statement is: this stops mistakes and laziness, not a determined
  adversary who owns your workflow files.
- **Your server is now in the loop.** If the judge is down, nothing is judged and PRs stay blocked.
  That is the right failure direction, but it is a machine you have to keep alive, patched, and
  reachable from GitHub.
- **The judge runs code from a pull request.** That is the job. The limits in `judge/README.md`
  (no network, read-only, memory/cpu/pid caps, no capabilities, a wall clock) are what keeps it
  contained, and they are only as good as the host's docker daemon. Do not put the judge on a box
  that holds anything else you care about.
- **The holdout suite is only as good as its scenarios.** It is your specification in executable
  form. Tests that only restate the visible ones buy you nothing.
- **Nothing here reviews design.** The judge says "the behaviour I wrote down still holds". It does
  not say "this is the right feature".
- **Secrets on the judge host are readable by anything the judge runs.** The app container and the
  suite container get no credentials and no network, but the judge service itself holds the check
  token. Keep it to `checks: write` on one repo and it can do nothing else.

---

## Layout

```
app/
  main.py            FastAPI app, /health
  models.py          Product, CartItem, Order, OrderItem
  schemas.py         request/response models
  payment.py         the one payment method, deterministic
  routers/           products, cart, orders, admin
  seed.py            demo catalog when SEED_DEMO=1
tests/               visible tests: what the agent is allowed to read
.gates/gates.py      the six deterministic stages, for local runs
.github/workflows/   judge.yml: build, push to ghcr, sign, POST, stop
judge/               the service that judges: signature, container, suite, report, check
  service/           runner.py (limits), security.py (HMAC), checks.py (check runs)
  tests/             the judge's own tests, including the fake container CLI
  README.md          deployment: what to provide, where each value goes
scripts/             setup-github.sh, protect-main.sh
docs/                security-model.md, the longer version of the table above
```
