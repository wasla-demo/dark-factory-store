# Decisions

Things that were decided, why, and what it would take to change them. A decision here is not a
task: the ones marked **open** are waiting for the owner, and nothing in the repository acts on them.

## 2026-12-17 — The live application runs on the default admin token (**open**)

**What is true.** Nothing in this repository sets `ADMIN_TOKEN` for the live application. The value
comes from `app/settings.py`, which falls back to `dev-admin-token` when the variable is unset, and
the only place a different value could come from is the Coolify resource's environment. The gate
boots its own throwaway container with exactly that default, and the README's example command uses
it too. So the working assumption, until someone sets the variable, is that the live admin API
answers to a string that is printed in this repository.

**Why it was not changed here.** Setting the variable is a change to a running system, and this
week's work has been deliberately limited to things that cannot take the live site down. A token
change also has to be done in the same breath as wherever the token is used, or the admin endpoints
start answering 401 to whoever was using them.

**What changing it takes.** Generate a random value, set it as `ADMIN_TOKEN` in the Coolify
application's environment, redeploy, and confirm the admin endpoints answer 401 without it and 200
with it. The gate is unaffected: it sets its own value. The `probe` job checks `/health`, the served
commit and the leak paths, and does not touch the admin API, so nothing in CI needs the new value.

## 2026-12-17 — Deploy by attested digest, through the API, beside the live site

**What was decided.** The deploy path for the attested image is a second Coolify resource
(`dark-factory-store-digest`, uuid `xyuptfi54bovyxdh0chb7zea`) with its own generated address and no
domain. The git-based application keeps the real domain and is untouched. Every push to main patches
the digest resource to the image CI signed for that commit, deploys it, waits for `running:healthy`
and requires a `200` from its `/health`.

**Why beside it, not instead of it.** A cutover would put the live site behind an unproven path on
the same day the path was written. Running both means the digest path can fail loudly every day
without a visitor noticing, and the cutover stays a separate, deliberate step: point the domain at
the digest resource once it has a week of green runs behind it.

**What it costs.** Two containers for one application, and a Coolify resource that is only as honest
as the job that watches it. That is why the job fails on any status that mentions `unhealthy` rather
than matching the word `healthy` anywhere in the string.

## 2026-12-17 — The digest is stored as `sha256-<hex>` in the tag field

**What was decided.** The image reference is split across two fields: the plain repository name in
`docker_registry_image_name`, and `sha256-<64 hex characters>` in `docker_registry_image_tag`.

**Why.** Coolify's own documentation describes the tag field as holding "the selected tag or a
digest stored as `sha256-<64-character-digest>`". Two earlier forms were accepted by the API with a
`200` and then had nothing to pull: a bare 64-character hash, and an `@sha256` suffix on the name
with the hash in the tag. The API validating the request is not the same as the field holding
something the registry can resolve, which is the general lesson and the reason the job reads the two
fields back after patching them.

## 2026-12-17 — `qbizns` reviews the gate; it does not read the suite

**What was decided.** The owner's personal account is a collaborator on `dark-factory-store` so that
"Require review from Code Owners" has a second identity to ask, and is not a collaborator on
`dark-factory-holdout`.

**Why.** GitHub never lets an author approve their own pull request, so with one account the code
owner rule would block every gate change forever. The holdout repository stays at zero collaborators
so that approving a change to the gate does not come with the ability to read the tests that judge
it. The two decisions pull in opposite directions on purpose, and this is where the line sits.

## 2026-12-18 — The agent gets its own identity: a GitHub App, not a PAT

**What was decided.** The coding agent stops working through a person's account. It gets its own
GitHub App installation on this repository, scoped to contents and pull requests, with tokens minted
per job that expire within the hour. No workflows write, no admin: it cannot edit
`.github/workflows/` and cannot change the gate. The owner stays the reviewer.

**Why an App rather than a personal access token.** A PAT is a long-lived secret that belongs to a
person. It carries everything that person can do, it stays valid until someone remembers to revoke
it, and it cannot be narrowed for one job. An installation token is minted for the job that needs it,
expires in about an hour, and carries only what the installation was granted. The failure modes
differ too: a leaked PAT is a standing credential, a leaked installation token is usually expired
before anyone notices it.

**Why this one matters more than it sounds.** The gate's claim is that an agent cannot wave its own
change through. Today the agent works through a human account that is a code owner, so it can edit
the workflows and can approve a change to the gate. Every other control here is only as strong as the
weakest path around it, and that is the path. The App is also what makes the second code owner
unnecessary: the reason two accounts sit in `CODEOWNERS` is that GitHub never lets an author approve
their own pull request, and an App cannot review at all.

**What changing it takes.** Create the App, install it on this repository only, grant contents and
pull requests, store the App id and private key as secrets, and use them wherever the agent's
credential is used today. Then read the branch rules back and confirm that a pull request authored by
the App cannot merge without the owner's review.

**Done (2026-12-20).** Installed as `wasla-demo-df-coder` (App ID `6310128`, installation `195172165`)
via the 1-click GitHub App Manifest flow, restricted strictly to `wasla-demo/dark-factory-store` with
`contents: write`, `pull_requests: write`, `checks: read`, and `metadata: read` (no `workflows`, no
`administration`, and not installed on `wasla-demo/dark-factory-holdout`). Live boundary proofs
verified with a freshly minted 1-hour repo-scoped installation token: holdout reads return `HTTP 404`,
attempts to modify `.github/workflows/` on a branch fail with `HTTP 403` (`Resource not accessible by
integration`), and direct writes to `main` fail with `HTTP 409` (`Changes must be made through a pull
request. 10 of 10 required status checks are expected.`). This decision update was itself committed and
opened as a pull request by `wasla-demo-df-coder[bot]`.

## 2026-12-18 — Central reusable workflows are the next step

**What was decided.** The gate will live in one repository as reusable workflows the other
repositories call, instead of being copied into each of them.

**Why.** Copying is what happens today, so a hole in the gate is a hole in every copy, and a fix is
one pull request per copy. The owner's other repositories are the reason it matters: the second copy
is where the drift starts.

**Why not this week.** Centralising changes how every workflow is invoked. This week's work went into
making the gate trustworthy on one repository, and moving both at once would mean the thing being
changed and the thing judging the change move together.

**What it takes.** Put the six stages and the nine security jobs behind `workflow_call`, pass the
per-repository facts (policy file, pins, image name, deploy target) as inputs rather than copies, and
prove it on a second repository before touching a third.

## 2026-12-18 — Deferred: splitting the work across three VMs

**What was proposed.** Three virtual machines, so that the agent's code never runs on the same host as
the control plane or the deployment.

**Why it was deferred.** It is real isolation, and it is the wrong thing to buy first for one person
with one server: three hosts to patch, three sets of credentials, three places to look when something
is down, paid every week, against a threat that separating the agent's identity and scoping its token
already moves a long way.

**What would bring it back.** The agent getting a shell on a host that also serves customers, or a
second person getting write access to the deployment path.

## 2026-12-18 — Deferred: applying the tiers beyond this document

**What was decided.** `docs/tiers.md` describes three tiers and their real costs, measured from this
repository's runs. Only Tier 1 exists here. Rolling the other two out to other projects is deferred.

**Why.** Writing the tiers down costs nothing and can be argued with. Rewriting three workflows to
implement them, in the week the gate itself stopped being red, would put a proven path back into
motion for a benefit nobody has measured yet. The first project that actually needs a light tier is
the right place to build it, not this repository in advance.

**What changing it takes.** A real repository that wants Tier 3, a workflow that runs the fast half of
the gate there in under a minute, and a run on it that somebody has read.
