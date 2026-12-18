# Tiers

The gate in this repository is strict on purpose, and strictness copied onto a two-page static site
is a tax with no return. So: three tiers, what each one requires, what it deliberately leaves out,
and what it costs.

Every number below comes from this repository's own runs on 2026-12-18, not from an estimate. The
pull-request figures are runs 50301547473 (`gates`), 50301547404 (`security-gate`) and 50301547544
(`deploy-and-probe`); the merge figures are 50302537987, 50302537943 and 50302538019, which are the
three workflows on `3c88983`. Re-measure before trusting them a month from now.

## What one run costs

A workflow costs the sum of its jobs' running time. A job that never starts costs nothing. Measured
in minutes:

| workflow | on a pull request | minutes | on a merge to main | minutes |
| --- | --- | --- | --- | --- |
| `gates` | gate-build, gate-holdout, the summary job | 1.62 | gate-build and the summary job (the holdout is skipped on a push) | 0.50 |
| `security-gate` | nine jobs, seven of them scanners | 3.54 | the same nine | 3.61 |
| `deploy-and-probe` | attest only; deploy and probe are skipped | 0.80 | attest, deploy (coolify), deploy (digest), probe | 4.96 |
| **total** | | **5.96** | | **9.07** |

Two things fall out of that table, and both matter before choosing a tier.

**The scanners are the bill, not the gate.** Nine jobs of five to sixty seconds each add up to 3.5
minutes on every push: more than half of what a pull request costs, and more than twice what the
entire `gates` workflow costs.

**What you feel is the slowest job, not the total.** A pull request is judged in about 2.2 minutes,
with `gates` as the long pole. A merge takes about 4.0, because `deploy (coolify)` waits for the
container to come back healthy. Tier 3 exists to keep that number under a minute.

**Dollars, on a private repository.** GitHub meters Actions in money rather than a pool of minutes: a
standard Linux runner is $0.006 a minute, and GitHub Free includes $12 of compute a month for private
repositories (Pro, $18). This repository is public, so none of the above appears on a bill. On a
private copy at the same activity, 5.96 minutes a pull request and 9.07 a merge comes to about three
dollars a month. The tier choice is therefore not a cost decision at one project's scale; it is a
decision about how long a change waits to be judged, and how much has to be true before it is let
through.

## Tier 1 — strict: anything that takes money or holds customer data

Everything in this repository as it stands.

Required on a pull request: `gate-build` (secrets, lint, types, unit, mutation, build), `gate-holdout`
against the private suite, the summary job that refuses to pass when either half is missing, the nine
jobs in `security-gate`, and the policy layer that turns their output into pass, warn or block.

Required on a merge: attestation of the image digest, the deploy, the probe against the live app, and
the digest deploy beside it.

Deliberately left out: nothing.

Cost: 5.96 minutes per pull request, 9.07 per merge; about 2.2 and 4.0 minutes of wall clock. At
sixty pull-request pushes and twenty merges a month, 539 minutes, about $3.23.

The holdout belongs here and nowhere else, because it is the only check the author cannot read, and
therefore the only one that catches an author who has learned to satisfy the tests that are visible.

## Tier 2 — standard: internal tools, no customer at the door, no money

Required on a pull request: `gate-build` with mutation and build, the summary job, the nine jobs in
`security-gate` minus the SARIF upload, and the policy layer.

Required on a merge: attestation, the deploy, the probe.

Left out, and what that costs:

- `gate-holdout`. You lose the only check the author cannot tune. Tolerable when the author and the
  owner are the same person and the tool holds nothing a customer would miss.
- `publish findings (SARIF)`. You lose the history in the Security tab. You do not lose the verdict:
  the scanners are read by the policy job, not by the upload.
- `deploy (digest)`. You lose the attested-digest resource beside the live app, and with it the only
  evidence that what is running is what CI signed. Keep the attestation itself; it is that job's
  input.
- The mutation floor stays. It is the one check that notices a test which quietly stopped testing
  anything.

Cost: 4.59 minutes per pull request, 8.10 per merge. At the same activity, 437 minutes, about $2.62.

That is a saving of about a fifth, which is smaller than it sounds and worth saying plainly: at this
size, dropping jobs saves minutes, not money. The change that would actually reshape a Tier 2
project is running the nine scanners on a schedule instead of on every push. That is a change to the
workflows, not a documentation exercise, and it is not done.

## Tier 3 — light: static sites and documentation

One workflow, one job:

    python .gates/gates.py --only secrets,lint,types,unit

Required on a pull request: that job and nothing else. Required on a merge: the same job, and no
deploy jobs. Deployment is the host's own build (Pages, or any static host), which is already the
thing that fails loudly when a site does not build.

Left out: the image build, the mutation stage, the holdout, the security scanners, attestation, the
probe, and every deploy job. What that costs you: no proof the site builds from a clean checkout, no
mutation score, no vulnerability history. `gitleaks` stays, because it is the cheapest job in the set
at fourteen seconds and a committed credential is the one mistake a static site can still make.

Cost: one job of about a minute. At sixty pushes and twenty merges a month, 80 minutes, about $0.48.
The number that matters here is the wall clock: under a minute, because there is nothing behind it to
wait for.

## Choosing

| the project | tier |
| --- | --- |
| takes a payment, holds customer data, or has a login | 1 |
| internal tool, back office, nothing a customer sees | 2 |
| a site that serves files, or a repository that is only documentation | 3 |

Moving up a tier is cheap. Moving down is a decision, because every tier below 1 gives up the
holdout, and the holdout is the only part of this gate that a determined author cannot satisfy by
reading it.

This file describes the tiers; it does not implement them. Only Tier 1 exists in this repository
today. Applying the other two to other projects is deferred, and the reason is in
`docs/decisions.md`.
