# Playbook: put this loop on another project

This repository is a small store with a large gate around it. The store is not the point: the gate
is. This is the order to copy it onto another project, what to change, and what to do when a run goes
red. It assumes GitHub, Actions and a Coolify instance, and it assumes one person plus an agent, which
is the case this was built for.

## What you are building

Three things, in this order, because each one is what makes the next one worth having:

1. **A gate** that answers one question on every pull request: would this change, if it were wrong,
   be caught? Six stages, deterministic, no model in the loop. It fails closed: a stage that cannot
   run is a failure, never a skip.
2. **A judge the author cannot read.** The acceptance tests live in their own private repository and
   are run by CI against the built image, over HTTP. The agent's credentials cannot see them, so the
   agent cannot tune the code to the tests it can read.
3. **A deploy that only accepts what CI signed**, for a commit that is already on main, watched until
   it is healthy and answering.

## Inventory

Two repositories, four credentials, one label, one environment.

| what | where it lives | notes |
| --- | --- | --- |
| `<owner>/<project>` | public, the code under judgement | `main` protected, `gates` required |
| `<owner>/<project>-holdout` | **private**, zero collaborators | the acceptance suite; nothing else |
| coding agent's token | the agent | fine-grained, this repository only: Contents + Pull requests |
| `HOLDOUT_TOKEN` | Actions secret | read-only on the holdout repository, with an expiry |
| `COOLIFY_TOKEN` | Actions secret | scoped to the project it deploys, not an admin key |
| `COOLIFY_URL`, `COOLIFY_APP_UUID` | Actions variables | the live application |
| `gate-change-approved` | repository label | a change to the gate needs it |
| `production` | environment | anything configured there applies before a deploy |

The split between the agent's token and `HOLDOUT_TOKEN` is the whole design. If one token can read
both repositories, the agent can read the judge and the exercise is over.

## Order of operations

1. **Copy the gate.** `.gates/` (the six stages and the policy layer), `.github/workflows/` (gates,
   security-gate, deploy-and-probe), `.semgrep/pinned-rules.yml`, `CODEOWNERS`, and the test files
   that test the gate itself (`tests/test_gate_policy.py`, `tests/test_gate_mutation.py`,
   `tests/test_gate_pins.py`, `tests/test_gate_holdout.py`).
2. **Pin what the gate runs on.** Every action by commit SHA, every scanner image by digest, and the
   vulnerability database in `.gates/pins.json` with an expiry. `python .gates/pins.py check` fails
   the run when a pin is past its expiry, which is the only thing that makes a pin get looked at.
3. **Create the holdout repository, private, with no collaborators.** Move the acceptance tests in.
   They must import nothing from the project: they talk HTTP to a running container.
4. **Set the secrets and variables** above. Then run the gate once on a pull request that changes
   nothing, and read every stage's output before trusting any of it.
5. **Protect main**: `scripts/protect-main.sh`. It applies the settings and reads them back, and it
   fails when the repository and the script disagree. Run it from a checkout with `gh` authenticated.
6. **Add the second identity** before turning on "Require review from Code Owners". A code owner rule
   with one account blocks every gate change forever, including the owner's own.
7. **Record the holdout baseline** from a green run on main: dispatch `gates` with
   `record_holdout_baseline`, download the artifact, commit it on a labelled branch. Until this
   exists, every scenario reads as one that never passed.
8. **Wire the deploy last.** The digest path can be proven beside the live site without touching the
   domain. The cutover is a separate decision; see `docs/decisions.md`.

## The daily loop

1. The agent opens a pull request. `gates` and `security-gate` run on it.
2. A red gate is the agent's work, not yours: the failing stage names itself, and the mutation stage
   names the mutant that survived.
3. A red `holdout` run is read by class, never by assertion text: `REGRESSION` is your diff,
   `STILL_FAILING` is main, `FAIL_TO_PASS` is the evidence the change did something.
4. A green pull request needs a code owner review if it touched the gate, and no review otherwise.
5. Merge. `deploy-and-probe` waits for the gates on that commit, deploys, and probes the live app;
   `deploy (digest)` patches, deploys and polls the digest resource beside it.

## When it goes red, in the order to check

| symptom | first thing to look at |
| --- | --- |
| `gate-holdout` failed on the token check | the secret is missing or expired; the gate fails closed on purpose |
| holdout `REGRESSION` | the diff under `app/` |
| holdout `STILL_FAILING` | main, not you: the suite was already red there |
| mutation below the floor | the named survivors, then a test each; raise the floor only after they die |
| `policy` blocked | the report table: `verified` or `CRITICAL` + `fixable` are the two rules nothing configures away |
| `pins (expiry)` | move the pin forward in `.gates/pins.json`, on a labelled branch |
| deploy: `Coolify refused ...` | the response body is printed; a `404` there is usually the app uuid, not the token |
| deploy: `running:unhealthy` | the image's own `HEALTHCHECK`, and whether the resource is pulling the digest at all |
| probe: `/health never returned 200` | Traefik has no router for that host, which is what a 404 from it means |
| `... is not on main` | a dispatch named a branch commit; that is the check working |

## Rules that turned out to matter

- **A skip is not a pass.** Every stage fails when it cannot run. The first version of this gate
  could be turned green by deleting a folder.
- **The baseline is committed, never self-updating.** A baseline that rewrites itself is not a
  baseline.
- **Read the field back.** An API that returns `200` has accepted your request, not stored what you
  meant. Both the digest form and the health status were found this way.
- **Say the word exactly.** `running*healthy*` matches `running:unhealthy`. A status gate that
  cannot tell those apart is worse than no gate.
- **One pull request, one click.** Every separate pull request is attention charged to a person. Batch
  a coherent change, and keep the gate's own changes labelled and reviewable.
