# Security model: what makes the judge out of reach

Short version: the acceptance tests live in a repository the coding agent cannot authenticate to,
the verdict is written by a service on your own machine, and the thing that builds the image has no
way to write that verdict.

## The four boundaries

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
  that touches the judge.
- `ADMIN_TOKEN` comes from the environment. The default `dev-admin-token` is for local use and the
  README says so. The judge generates a fresh one per run and passes it to the app and the suite
  only.
- The judge hands its registry token to `docker login` on stdin, never on a command line, and its
  logs are written under `JUDGE_DATA_DIR`, which holds no secrets.
- The check run carries the verdict and the failing scenario ids. Assertion text, expected values
  and logs stay on the judge's disk: a check summary is visible to anyone who can read the pull
  request, and the suite is private for a reason.
