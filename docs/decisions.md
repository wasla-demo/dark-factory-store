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
