# dark-factory-store

A deliberately small online store, and the shape of the loop that lets a coding agent work on
it all day without ever being trusted with the decision to ship.

Store: FastAPI + SQLAlchemy, SQLite by default (Postgres optional), products, cart, one checkout,
one payment method, an admin who adds products. About 1,200 lines including tests. The point is not
the store. The point is where the tests and the gate live.

---

## Where everything physically lives

This is the part worth reading twice, because it is the whole design.

| Thing | Lives in | Who can read it | Who can change it |
| --- | --- | --- | --- |
| Store code, visible tests (`tests/`), gate runner (`.gates/gates.py`), workflow (`.github/workflows/gates.yml`) | this repo, on GitHub | anyone with repo access, including the coding agent | the coding agent, in a pull request |
| Acceptance tests (`tests/test_acceptance_*.py`) | **`dark-factory-holdout`, a separate PRIVATE repo** | only identities holding a token for it | you, by hand |
| The token that reads the holdout repo | **GitHub Actions secret `HOLDOUT_TOKEN`** in this repo | GitHub, at workflow runtime | you, in Settings > Secrets |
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
- **The gate exits non-zero on any failure and writes `.gates/report.json`**, which the workflow
  uploads as an artifact. The PR comment you read later is that file, not a model's opinion.

### What runs when, and what it costs

A pull request runs all six stages, which means it really does build the image, boot the container
and drive the private suite over HTTP against it. A push to `main` runs only the four fast ones
(`secrets`, `lint`, `types`, `unit`), because `main` only ever receives code a pull request already
proved; re-cloning the private suite and rebuilding the image there would only spend minutes.

Caching: `setup-python` caches the pip downloads against `requirements*.txt`, `buildx` keeps the
docker layers in the Actions cache (`--cache-from type=gha`), and `.mypy_cache` / `.ruff_cache`
are restored between runs. Concurrency is per branch with `cancel-in-progress`, so pushing twice
in a row cancels the first run instead of paying for both.

Changing the gate itself is a human act: the workflow fails any pull request that touches
`.gates/` or `.github/workflows/`, unless that pull request carries the `gate-change-approved`
label, which only someone with write access can add. That is also how this repo's own cost-control
change to the workflow was landed.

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

The gate reports itself while it runs, so a run can be watched somewhere other than a GitHub
tab. Two outputs, every run:

- **`.gates/gate-status.json`**, uploaded as the `gate-status` artifact. The workflow uploads it
  with `if: always()`, so a red run has it, and so does a run where a stage blew up.
- **The same events, POSTed one at a time** to `GATE_WEBHOOK_URL`, when that variable is set. On
  Actions it comes from the optional `GATE_WEBHOOK_URL` secret; a fork's PR never gets it.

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
visible tests and fails the gate: the acceptance suite catches that adding the same product twice
now overwrites the line instead of accumulating it, and that line totals stopped counting units.
The second commit fixes both. The check on that PR goes red, then green, and the PR is left open
for you to merge.

Read the red run's log to see exactly which scenario failed and what it expected. That log is the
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
   on the project repo, nothing else. A second fine-grained PAT for CI: read-only on the holdout
   repo. Different tokens, different scopes. This is the load-bearing step; everything else is
   detail.
3. **The secret.** Save the CI token as `HOLDOUT_TOKEN` in the project repo's Actions secrets. Never
   in a file, never in chat, never in the workflow.
4. **The gate.** Copy `.gates/gates.py`, keep the six stages, keep "missing holdout = fail".
5. **The workflow.** Copy `.github/workflows/gates.yml`. The second `actions/checkout` step is the
   one that matters: it pulls the private repo into `.holdout` with that token.
6. **Protect main.** Require the `gates` check, require a pull request, no direct pushes, no force
   pushes. `scripts/protect-main.sh` does it.
7. **Give the agent a work order, not a goal.** "Make the gate green" is the instruction. It can
   read the gate's failure output; it cannot read the test.
8. **You merge.** That is the only step in the loop that a human keeps, and it is the point.

---

## What this does not protect you from

Being straight about the limits, because a loop you trust for the wrong reason is worse than none:

- **The agent can edit the gate in the same PR.** The workflow refuses any PR that touches
  `.gates/` or `.github/workflows/` unless the PR carries the `gate-change-approved` label, and the
  required check pins the check name, so removing the job leaves the PR blocked. But an agent that
  edits the workflow *and* keeps a job named `gates` can fake a pass. Closing that needs a path
  ruleset with a second reviewer (a second GitHub account, or an org team). Solo, the honest
  statement is: the gate stops mistakes and laziness, not a determined adversary who owns your
  workflow files.
- **The holdout suite is only as good as its scenarios.** It is your specification in executable
  form. Tests that only restate the visible ones buy you nothing.
- **Nothing here reviews design.** The gate says "the behaviour I wrote down still holds". It does
  not say "this is the right feature".
- **Secrets in CI are readable by anything the workflow runs.** If a PR's code runs in the same job
  as the secret, that code could read it. This workflow never executes PR-supplied scripts before
  the holdout checkout, and the runner is ephemeral, but do not add steps that run untrusted code
  ahead of the secret.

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
.gates/gates.py      the six deterministic stages
.github/workflows/   gates.yml, the required check
scripts/             setup-github.sh, protect-main.sh
docs/                security-model.md, the longer version of the table above
```
