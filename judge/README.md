# The external judge

The gate used to run on GitHub. Now GitHub builds and says so, and a service on
your own server decides.

```
pull request
   │
   ├─ GitHub Actions (judge-dispatch)
   │     build the image  →  push ghcr.io/<owner>/dark-factory-store:<sha>
   │     sign one JSON body with the shared secret, POST it, stop
   │
   └─ the judge (this directory, on your server)
         verify the signature        (unsigned or tampered: 401, nothing runs)
         same sha seen before?       (yes: return the stored result, run nothing)
         docker pull <image>         (by sha tag, never latest)
         fetch the commit            (git, then checked against the sha)
         gitleaks                    (secrets in the commit)              any
         semgrep                     (code patterns, rules pinned here)   finding:
         trivy                       (fixable CRITICAL/HIGH in the image) fail, stop
         docker run                  (no network, read-only, capped, then killed)
         run the private suite       (a second container, same netns, suite mounted ro)
         advisory LLM review         (optional, no key: does not run, cannot change the verdict)
         write report.json + summary.md, keep them
         POST a check run            (external-judge: success or failure)
```

Two properties are worth naming before the instructions:

- **GitHub cannot produce a green verdict.** It has no test runner, no suite and
  no verdict step. Its only power is to say "I built this commit", and the check
  that branch protection reads is not one it can write.
- **Every way of failing is a failure.** The image will not pull, the container
  will not boot, `/health` never answers, the suite writes no junit file, the
  suite runs zero scenarios, a scenario is skipped, the wall clock runs out, the
  judge itself throws: all of those post `failure`. Nothing here turns "could not
  check" into "passed".

---

## 1. What you must provide

| what | where it goes | how to get it |
| --- | --- | --- |
| The shared secret that signs the webhook | `JUDGE_HMAC_SECRET` in `judge/.env` **and** the repository secret `JUDGE_HMAC_SECRET` | `openssl rand -hex 32`. Same value in both places, nothing else knows it. |
| A token that may write the verdict | `JUDGE_GITHUB_TOKEN_COMMAND` and the three `JUDGE_GITHUB_APP_*` values in `judge/.env` | The **GitHub App route** below: create the App, install it on the one repo, put its key on this host. The image ships `mint-installation-token`, which mints an installation token from that key on every verdict, so the judge can post a **check run**: a title, a summary, the failing scenario ids and a re-run button. |
| A token that may read the image | `JUDGE_REGISTRY_TOKEN` (+ `JUDGE_REGISTRY_USER`) in `judge/.env` | Fine-grained PAT with **Packages: read**, or a classic token with `read:packages`. A GHCR package starts private even when its repo is public. Skip it if you set the package to public. |
| The address of the judge | repository secret `JUDGE_WEBHOOK_URL` | `http://<your-host>:8080/webhook`. If it is not reachable from the internet, put a tunnel or a reverse proxy in front, or run the workflow on a self-hosted runner inside your network. |
| The private suite, checked out | `JUDGE_HOLDOUT_DIR` (default `/srv/holdout`) | `git clone https://github.com/<owner>/dark-factory-holdout.git /srv/holdout`. The judge never fetches it; a timer keeps it current (step 6). |

The repository secrets go in **Settings > Secrets and variables > Actions**:
`JUDGE_HMAC_SECRET` and `JUDGE_WEBHOOK_URL`. Everything else stays on your server
in `judge/.env`, which is gitignored.

### The App route (primary): `dark-factory-judge`

A check run needs a GitHub App installation token. GitHub answers a personal
access token with `403 You must authenticate via a GitHub App`, so the App is not
optional if the verdict is to carry a summary and a re-run button.

1. **Create the App** at `github.com/settings/apps/new`, on `wasla-demo`:
   name `dark-factory-judge`, homepage this repo, and **no webhook** (untick
   **Active**). The workflow calls the judge; GitHub never does.
2. **Repository permissions, and nothing else:** `Checks: Read and write`,
   `Contents: Read-only`, `Metadata: Read-only` (metadata comes with them).
   No organization or account permissions, no events.
3. **Install it** with **Only on this account** and **Only select
   repositories** → `dark-factory-store`. Not all repositories: the App only
   ever writes a check on the one repo.
4. **Generate a private key** on the App's page and put it on this host, under
   `JUDGE_DATA_DIR`, which the container already mounts:

   ```bash
   install -m 600 ~/Downloads/dark-factory-judge.*.private-key.pem \
     /srv/judge/dark-factory-judge.private-key.pem
   ```

5. **Fill three values in `judge/.env`:** the App ID (the App's General page),
   the installation ID (the number in
   `github.com/settings/installations/<id>` after installing), and the key path.
   `JUDGE_GITHUB_TOKEN_COMMAND` already points at
   `/usr/local/bin/mint-installation-token`, which is
   `judge/scripts/mint-installation-token` copied into the image.
6. **Try it by hand** before trusting a verdict to it:

   ```bash
   docker compose exec judge mint-installation-token | cut -c1-4   # ghs_
   ```

`mint-installation-token` prints one token on stdout and nothing else. It signs
the JWT itself in plain Python, because the judge image carries no openssl and no
crypto package, and the key never leaves this host. The judge runs it on every
verdict; a failure there is reported as a failed verdict, never a pass.

### The fallback: a personal access token

Still supported, and documented so the trade is visible. Fill
`JUDGE_GITHUB_TOKEN` (classic `repo`, or fine-grained with **Contents: read and
write**) and comment out `JUDGE_GITHUB_TOKEN_COMMAND`. The judge tries the check
run, gets the 403, and posts a **commit status** named `external-judge` instead:
one line of text, same context name, and branch protection can require it just
the same. You lose the summary, the failing scenario ids and the re-run button.

---

## 2. Install on your server

Needs docker, docker compose, and a checkout of this repo.

```bash
# 1. the judge itself
cd dark-factory-store/judge
cp .env.example .env
$EDITOR .env                                  # fill in the values above
openssl rand -hex 32                          # paste into JUDGE_HMAC_SECRET (both places)

# 2. the image the private suite runs in, built once
docker build -t dark-factory-judge-runner:1 ./runner-image

# 3. the directories the judge owns (paths must match what is in .env)
sudo mkdir -p /srv/judge /srv/holdout
sudo chown "$(id -u):$(id -g)" /srv/judge
git clone https://github.com/<owner>/dark-factory-holdout.git /srv/holdout

# 4. start it
docker compose up -d --build
docker compose logs -f judge                  # should print: judge 1.0.0 ready: ...
curl -s localhost:8080/healthz                # {"status":"ok",...}
```

`/srv/judge` and `/srv/holdout` are mounted at the same path inside the container
as on the host, on purpose: the judge starts sibling containers on the host's
docker daemon, so every `-v` it passes has to be a host path.

The judge binds to `127.0.0.1:8080`. If the workflow has to reach it from
GitHub, put it behind a reverse proxy or a tunnel, and set `JUDGE_ADMIN_TOKEN`
if you ever expose `GET /runs/*` (the webhook itself is protected by the
signature).

---

## 3. The security stages

The judge is not only an acceptance runner. Before the holdout is allowed to
start, three scanners have to come back clean, in this order. The order is in the
code, not only in this file: `STAGE_ORDER` in `service/runner.py`, enforced by
`Runner._enter`, which refuses to run a stage out of sequence. A test asserts the
order the commands actually ran in.

| # | stage | engine | reads | stops the run when |
| --- | --- | --- | --- | --- |
| 1 | `pull` | docker | `ghcr.io/<repo>:<sha>` | the image will not pull, or a registry login fails |
| 2 | `source` | git | the commit, fetched then verified against the sha | the commit cannot be fetched, or the checkout is not that sha |
| 3 | `secrets` | gitleaks | the commit, mounted read-only | any finding at all |
| 4 | `code` | semgrep | the same commit, plus the rules pinned in this repo | any ERROR or WARNING finding |
| 5 | `image` | trivy | the pulled image, exported to a tar | any CRITICAL or HIGH with a fix available |
| 6 | `holdout` | pytest | the private suite, against the running app | anything other than a full pass |
| 7 | advisory | an LLM, optional | the diff and the findings | nothing: it cannot change the verdict |

**Why this order.** Each stage is cheaper and more decisive than the one after it.
A leaked key or an `eval()` on a request body is a stop sign whether or not the
app boots; the image scan needs the image but not a running process; only the
holdout has to boot the app, drive it over HTTP and wait. Running it last means a
red security stage never spends nine minutes on a suite whose verdict cannot
change the answer.

**The containers.** Every engine runs the way the app and the suite run:

| engine | network | filesystem | user | limits |
| --- | --- | --- | --- | --- |
| gitleaks | `--network none` | read-only root, the commit mounted `:ro` | `JUDGE_RUN_USER` (1000:1000) | memory, cpus, pids, `cap-drop ALL`, `no-new-privileges`, wall clock |
| semgrep | `--network none` | read-only root, commit `:ro`, rules `:ro` | same | same |
| trivy | `--network none` for the scan | read-only root, image tar `:ro`, database cache | same | same |
| trivy database refresh | the default network, once per `JUDGE_TRIVY_DB_MAX_AGE_HOURS` | cache mounted read-write | same | same |

The one container with a route off the box is the database refresh, and it never
sees the image or the commit: it fetches a vulnerability database and exits. The
container that reads the untrusted image is offline.

**Pinned engines.** Each engine is pinned by digest, never by tag, in
`judge/.env` (`JUDGE_GITLEAKS_IMAGE`, `JUDGE_SEMGREP_IMAGE`, `JUDGE_TRIVY_IMAGE`).
A tag can be moved under you; a digest cannot.

**Pinned rules.** semgrep rules are not fetched from the registry at run time.
They live in `judge/rules/semgrep/`, travel in the judge image, and are described
by `judge/rules/semgrep/LOCK.json`: one sha256 per rule file, plus the semgrep
image they were proven against. Before every scan the judge verifies the rules
against that lock, refuses a directory holding a rule the lock does not name,
refuses a `JUDGE_SEMGREP_IMAGE` that differs from the locked one, then copies the
verified rules to `JUDGE_RULES_DIR` so the container can mount them from a host
path. Any of those failing is a failed stage, not a scan with fewer rules.

To change the rules:

```bash
# edit or add judge/rules/semgrep/*.yml, then:
./judge/scripts/update-semgrep-rules.sh
# it re-locks the hashes, prints what changed, and validates the rules against the
# pinned image when docker is available. Commit the rules and LOCK.json together.
```

To move to a newer semgrep, the same script takes the digest
(`--semgrep-image semgrep/semgrep@sha256:...`), and the script header lists the
steps, including setting `JUDGE_SEMGREP_IMAGE` to match.

**Findings have stable ids.** Every finding carries an id derived from the rule,
the file, and a hash of the matched context, and never from a line number. Move
the same bad line fifty lines down and the id is unchanged, so the report says
"known" instead of "new": the judge remembers every finding it has ever seen for
the repo in sqlite, with the commit that first carried it. Two engines reporting
the same rule at the same place are one finding, kept by a fixed precedence
(gitleaks, then semgrep, then trivy), with the other engine named in
`also_reported_by`. In practice gitleaks stops the run first, so a cross-engine
duplicate needs a non-blocking finding from an earlier engine; the mechanism is
enforced and unit-tested either way.

**Fail closed, specifically.** Every one of these is a failed stage, never a
skipped one: the commit cannot be fetched; the rules are missing or do not match
the lock; a scan container will not start; a scanner exits non-zero; its report
file is missing, empty, not JSON, or not the shape the parser expects; the
vulnerability database cannot be refreshed; the wall clock runs out. There is no
code path in `service/runner.py` that turns "could not check" into "passed" - the
tests in `judge/tests/test_security_stages.py` assert exactly that, one runtime
failure mode at a time.

**The advisory layer.** Last, optional, and unable to change anything. It runs
only when `JUDGE_ADVISOR_API_KEY` (or `ANTHROPIC_API_KEY`) is set and
`JUDGE_ADVISOR_MODEL` names a model; with no key it does not run at all. It reads
the diff and the findings and writes notes with a confidence score into the
report. No key, a refused request, a timeout, or a reply that is not the JSON it
asked for are all recorded as `failed` and change nothing: the verdict was already
decided. When a secret was found, the diff is withheld from the model entirely,
because the diff is where that secret is. Its text never reaches the check run on
GitHub: it is untrusted model output and it stays on your disk.

## 4. What a run looks like

```
$ curl -s -X POST localhost:8080/webhook \
    -H "X-Judge-Signature: $(...) " --data-binary @body.json
{"sha":"<sha>","status":"queued","duplicate":false}
```

By hand, the signature is what `judge/scripts/notify.sh` computes:

```bash
JUDGE_WEBHOOK_URL=http://127.0.0.1:8080/webhook \
JUDGE_HMAC_SECRET=<the secret> \
REPO=wasla-demo/dark-factory-store \
SHA=$(git rev-parse HEAD) \
IMAGE=ghcr.io/wasla-demo/dark-factory-store:$(git rev-parse HEAD) \
./judge/scripts/notify.sh
```

Then, on the judge host:

```bash
ls /srv/judge/runs/wasla-demo__dark-factory-store/<sha>/
# logs/  suite/  report.json  summary.md
cat /srv/judge/runs/.../summary.md
```

And on GitHub, on that commit: a check run named `external-judge` with the verdict
and the ids of the failing scenarios (or, with a personal access token, a commit
status of the same name). Assertion text stays on your disk.

Inspect without reading files:

```bash
curl -s localhost:8080/runs/<sha>          | jq        # status, conclusion, reason
curl -s localhost:8080/runs/<sha>/report   | jq        # the whole report
```

---

## 5. Judge one commit again

Deliberately not automatic. A commit is judged once, and a GitHub retry gets the
stored answer instead of a second run. To force a re-run:

```bash
docker compose exec judge python - <<'EOF'
from service.config import Config
from service.store import RunStore
config = Config.from_env()
store = RunStore(config.db_path())
print(store.forget("wasla-demo/dark-factory-store", "<sha>"))
store.close()
EOF
```

then deliver the same payload again (push an empty commit, or run `notify.sh` by
hand). Deleting the row is the only way to make the same sha run twice.

---

## 6. Require the check on main

`scripts/protect-main.sh` now requires `external-judge` instead of the old
`gates` check. Run it once after the judge has posted at least one check, or
GitHub will not accept the name:

```bash
./scripts/protect-main.sh
```

---

## 7. Keep the private suite current

The judge runs whatever is checked out at `JUDGE_HOLDOUT_DIR`. A stale suite
judges the wrong specification, so refresh it on a timer:

```bash
# /etc/systemd/system/holdout-refresh.service
[Unit]
Description=Refresh the dark-factory holdout suite
[Service]
Type=oneshot
Environment=JUDGE_HOLDOUT_DIR=/srv/holdout
ExecStart=/opt/dark-factory-store/judge/scripts/update-holdout.sh
```

```bash
# /etc/systemd/system/holdout-refresh.timer
[Unit]
Description=Refresh the holdout suite every 15 minutes
[Timer]
OnBootSec=2min
OnUnitActiveSec=15min
[Install]
WantedBy=timers.target
```

```bash
sudo systemctl enable --now holdout-refresh.timer
```

Or one cron line: `*/15 * * * * JUDGE_HOLDOUT_DIR=/srv/holdout /opt/dark-factory-store/judge/scripts/update-holdout.sh`.

---

## 8. The limits the app runs under

| limit | value | why |
| --- | --- | --- |
| network | `--network none`, and the suite joins that namespace | the app has no route anywhere; the suite reaches it on loopback only. Nothing is published to the host. |
| filesystem | `--read-only` root, tmpfs `/tmp` and `/data` | the app cannot write to its own image; SQLite gets a 64 MB tmpfs |
| memory | `--memory 512m --memory-swap 512m` | no swap, so the cap is real |
| cpu | `--cpus 1` | one run cannot take the box |
| processes | `--pids-limit 256` | a fork bomb dies |
| privileges | `--cap-drop ALL --security-opt no-new-privileges` | nothing to escalate with |
| user | `1000:1000` | not root inside the container |
| wall clock | `JUDGE_TIMEOUT_SECONDS` (900) | the container is killed and removed on the way out |

The three scanners get the same flags (see `service/scanners.py`), with their own
wall clock: `JUDGE_SCANNER_TIMEOUT_SECONDS` (600) each.

All of these are in `judge/.env` except the network mode, which is fixed in
`service/runner.py` on purpose.

If your acceptance suite ever needs the internet, that is a change to the runner
and a change to this table. Do not quietly switch the app to a bridge network:
the point of `--network none` is that the code under judgement cannot talk to
anything.

---

## 9. When it goes wrong

| symptom | where to look |
| --- | --- |
| check never appears | `docker compose logs judge`. With the App route, a `mint-installation-token: ...` line means the App values are wrong: the key path is not readable in the container, the App ID or installation ID is off, or the key was deleted. `403 ... You must authenticate via a GitHub App` is expected only on the PAT fallback; the judge then posts a commit status, which shows on the commit as `external-judge`. If neither appears, the token cannot write to the repo at all. A missing verdict blocks the pull request, which is the safe direction. |
| `could not pull` | the package is private: set `JUDGE_REGISTRY_TOKEN`. Or the workflow never pushed: look at the `judge-dispatch` run. |
| `the commit could not be fetched` | `JUDGE_SOURCE_REMOTE_TEMPLATE`, or a private repo without a token that can read contents. The judge refuses to scan a checkout that is not the sha in the delivery. |
| `the semgrep rules are missing or do not match their lock` | someone edited `judge/rules/semgrep/` without re-running `judge/scripts/update-semgrep-rules.sh`, or `JUDGE_SEMGREP_IMAGE` was changed alone. |
| `the vulnerability database could not be refreshed` | the refresh container could not reach the database: check `logs/04-trivy-db.log`. The judge fails rather than scanning against a database of unknown age. |
| a scanner wrote no usable report | `logs/secrets.log`, `logs/code.log`, `logs/image.log`. An engine that cannot do its job is a failure here, by design. |
| `never answered /health` | `logs/04-app.log` has the app's own output; the container log is kept as `logs/04-app.log` and the probe's as `logs/04-health.log` |
| `the private suite is missing` | `JUDGE_HOLDOUT_DIR` is wrong or the checkout is empty. The judge fails rather than skipping. |
| every run says `duplicate` | that sha was already judged; see step 4 |
| `401` in the workflow | `JUDGE_HMAC_SECRET` differs between GitHub and `.env` |

---

## 10. What this does not protect you from

Being straight about it, because the rest of this file is confident:

- **Your server is now in the loop.** If it is down, nothing is judged and pull
  requests stay blocked. That is the intended failure mode, but it is a machine
  you have to keep alive.
- **The judge runs arbitrary code.** The image it pulls was built from a pull
  request. The limits above are what keeps that contained; they are only as good
  as the host's docker daemon. Do not run the judge on a box that holds anything
  else you care about, and keep docker patched.
- **The judge's own code is not judged by the pull request.** It is deployed from
  your checkout, so an agent editing `judge/` in a pull request changes nothing
  until you deploy it. The workflow's guard still refuses a pull request that
  touches `judge/` without the `gate-change-approved` label.
- **A workflow that lies about the sha** could ask the judge to judge a commit
  other than the one under review. The payload pins the image to the sha, so it
  can only point at an image built for that sha; it cannot point at an image for
  a different commit. It could still push an image whose contents do not match
  the commit: that is the "agent owns the workflow" problem the label guard is
  for, and it is unsolved for a solo account.
- **The suite is still only as good as its scenarios.** The judge runs your
  specification; it does not write one.
- **The scanners are only as good as their rules and their database.** gitleaks
  finds what its patterns describe, semgrep finds what the rules in this repo
  describe, trivy finds what the database knew when it was last refreshed. A
  clean verdict means "none of the three had anything to say about this commit",
  not "this commit is safe".
- **The advisory layer reads attacker-controlled text.** It is given the diff of
  the pull request, which the author wrote, so it can be told anything by that
  diff. That is why it runs after the verdict, cannot change it, and its output
  never leaves the judge host.
