# Security model: what makes the judge out of reach

Short version: the acceptance tests live in a repository the coding agent cannot authenticate to,
the verdict is written by a service on your own machine, the commit and the image are scanned by
three pinned engines before the suite is allowed to run, and the thing that builds the image has no
way to write that verdict.

## The five boundaries

### 1. Repository boundary

`dark-factory-holdout` is private and contains nothing but acceptance tests. The agent's
credentials are a fine-grained personal access token limited to `dark-factory-store`, with
`Contents: read/write` and `Pull requests: read/write`. Ask that token for the holdout repo and
GitHub answers 404, exactly as if the repo did not exist. There is no local trick around a 404:
the object is not on the disk to be found.

### 2. Secret boundary

Nothing on GitHub can read the suite any more. The workflow does not clone it, so it holds no token
that could. What crosses the boundary is one HMAC-signed JSON body: repo, sha, image reference. It
carries no test content, no assertion text and no credentials.

- The shared secret exists in exactly two places: the repository secret `JUDGE_HMAC_SECRET`, and
  `judge/.env` on your server. Actions secrets are write-only: after you save one, GitHub never
  displays it again, and a pull request from a fork never receives it at all.
- The body is signed over its exact bytes, and the judge refuses anything that was not signed by
  that secret, or that was re-encoded after signing.
- The judge's own token needs `Checks: write` on one repository. It cannot read code, open pull
  requests or change settings.

### 3. Machine boundary

The image is built on GitHub's runner, from a clean checkout of the pull request, and pushed to
ghcr tagged with the commit sha. The judging happens on your server: the judge pulls that exact
image, runs it with no network, a read-only filesystem, memory and cpu caps, no capabilities and a
wall clock, and drives the private suite against it from a second container that shares only the
app's loopback.

So the agent's local environment, its shell history, its exported variables and its ability to edit
files on your disk stop at the boundary of that container. It cannot reach the suite, and it cannot
reach the process that decides.

### 4. Verdict boundary

The check run (or commit status) named `external-judge` is written by the judge, with the judge's
token. The workflow
has no step that can create it, no permission that would let it (`packages: write` and
`contents: read`, nothing else), and no way to mark it green. Deleting the judge's check from a pull
request does not produce a pass either: branch protection requires that name, so a missing check
leaves the pull request blocked.

### 5. Scan boundary

A verdict is not only "the suite passed". Before the holdout runs, three scanners read the commit
and the image, in this order, and any finding stops the run there:

| stage | engine | reads | mounted | network |
| --- | --- | --- | --- | --- |
| secrets | gitleaks | the commit | the commit, `:ro` | none |
| code | semgrep | the same commit + the rules in this repo | the commit and the rules, `:ro` | none |
| image | trivy | the pulled image, exported to a tar | the tar, `:ro` | none |

- **The scanners never hold a credential.** The only thing they are given is the source and the
  image. The judge fetches the commit itself, in the one step with a route off the box, verifies the
  checkout is the sha the signed delivery named, and mounts the result read-only. A token, when one
  is needed for a private repo, travels in the git process environment, never on a command line a log
  would keep.
- **The engines are pinned by digest**, not by tag, and the semgrep rules are pinned by sha256 in
  `judge/rules/semgrep/LOCK.json`. The registry cannot hand the judge a different ruleset, and a pull
  request cannot weaken a rule: the judge refuses a rules directory that does not match its lock, and
  refuses a semgrep image the lock was not made for. A rule change is a change to this repository,
  reviewed like any other.
- **A scan that cannot run is a failure.** A container that will not start, a non-zero exit, a report
  that is missing or unreadable, a vulnerability database that cannot be refreshed, a wall clock that
  runs out: each one ends the run as `failure` with the reason naming the step. The old gate could
  turn a check it could not perform into a pass; this one has no such path, and
  `judge/tests/test_security_stages.py` asserts that one failure mode at a time.
- **Findings are identified, not counted.** Every finding's id is derived from the rule, the file and
  a hash of the matched context, never from a line number, so the same problem on a later commit is
  the same finding with the same id. The judge remembers them per repo, so a report says "known since
  `<sha>`" rather than "new" when a line has only moved. A secret is never part of that identity:
  gitleaks runs with redaction on and only its redacted match is hashed.
- **The advisory layer is inside the boundary, not above it.** It runs last, only with an API key,
  and its output is written to the judge's disk and never to the check run. It cannot change a
  verdict, its absence is never a failure, and the diff is withheld from it whenever a secret was
  found. It reads attacker-written text, so it is treated as untrusted output from a tool, not as a
  judge.

## The attack this design does not stop

An agent that rewrites `.github/workflows/judge.yml` in the same pull request could push an image
whose contents are not the commit, and ask the judge to judge that. The judge would pull it, run it,
and report honestly on the wrong thing. This repo makes that loud rather than silent:

- The workflow fails any pull request that touches `.gates/`, `.github/workflows/` or `judge/`,
  unless the pull request carries the `gate-change-approved` label, which only someone with write
  access can add.
- `main` requires the check named `external-judge`. Remove the workflow and the required check never
  reports, so the pull request stays blocked forever. That fails closed, which is the property you
  want.
- But a workflow that keeps pushing an image *for the right sha* with the wrong contents is not
  something a solo account can prevent: whoever can write the workflow can write what it builds.

To close it, protect the path, not the file: a repository ruleset on `main` with
"Require a pull request before merging" and required reviewers for `.github/**`, `.gates/**` and
`judge/**`. That needs a second identity that can review, which means a second free GitHub account
added as a collaborator, or an organization with a reviewers team. Until then, treat this as
protection against mistakes and shortcuts, not against an adversary.

## Secrets hygiene that is enforced, not just documented

- `.env` is gitignored, in the store and in `judge/`; both `.env.example` files carry placeholders
  only.
- The `secrets` gate stage scans every tracked file for private keys, GitHub tokens, AWS keys, API
  keys and hard-coded credential assignments, and fails on a hit. Run it before you push anything
  that touches the judge. In the judge itself, gitleaks does the same job over the whole commit,
  with its own rule set and redacted output, and a hit stops the run before the code scan starts.
- `ADMIN_TOKEN` comes from the environment. The default `dev-admin-token` is for local use and the
  README says so. The judge generates a fresh one per run and passes it to the app and the suite
  only.
- The judge hands its registry token to `docker login` on stdin, never on a command line, and its
  logs are written under `JUDGE_DATA_DIR`, which holds no secrets.
- The check run carries the verdict and the failing scenario ids. Assertion text, expected values
  and logs stay on the judge's disk: a check summary is visible to anyone who can read the pull
  request, and the suite is private for a reason.
