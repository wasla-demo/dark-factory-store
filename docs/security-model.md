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

### 3. Machine boundary

The gate runs on GitHub's runner, in a fresh container, from a clean checkout of the PR. It does
not run on your laptop. So the agent's local environment, its shell history, its exported
variables, its ability to edit files on your disk, and its ability to edit the test files it can
see, all stop at the boundary of that job.

## The attack this design does not stop

An agent that edits `.github/workflows/gates.yml` in the same pull request can change what the
check does. This repo makes that loud rather than silent:

- The workflow fails any PR that touches `.gates/` or `.github/workflows/`.
- `main` requires the check named `gates`. Delete the job and the required check never reports, so
  the PR stays blocked forever. That fails closed, which is the property you want.
- But a job *renamed* to `gates` that runs nothing would report success. Nothing in a solo account
  prevents that, because whoever can write the workflow can write the check.

To close it, protect the path, not the file: a repository ruleset on `main` with
"Require a pull request before merging" and required reviewers for `.github/**` and `.gates/**`.
That needs a second identity that can review, which means a second free GitHub account added as a
collaborator, or an organization with a reviewers team. Until then, treat the gate as protection
against mistakes and shortcuts, not against an adversary.

## Secrets hygiene that is enforced, not just documented

- `.env` is gitignored; `.env.example` carries placeholders only.
- The `secrets` gate stage scans every tracked file for private keys, GitHub tokens, AWS keys, API
  keys and hard-coded credential assignments, and fails the build on a hit.
- `ADMIN_TOKEN` comes from the environment. The default `dev-admin-token` is for local use and the
  README says so.
- The holdout checkout uses `actions/checkout` with `token:`, so the token never appears in a
  command line, a URL in the log, or `.git/config` after the job.
