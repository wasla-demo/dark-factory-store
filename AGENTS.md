# AGENTS.md

This repository is a small store with a large gate around it. The gate is the point: on every pull
request it answers one question, would this change, if it were wrong, be caught? It is deterministic
and has no model in it, so it does not care whether you, another agent, or a person wrote the diff.

Read this file before your first edit. `PLAYBOOK.md` has the full loop and what to do when a stage is
red; `docs/decisions.md` has why the deploy path looks the way it does.

## The command to run before you push

    python .gates/gates.py --only secrets,lint,types,unit

No Docker needed. This is the same first half CI runs on your pull request, and it is the part that
catches almost everything: a committed credential, a lint error, a type error, a failing test.

If your change touches `app/` or `tests/`, run the whole thing as well:

    python .gates/gates.py

That adds the build, the mutation stage and the private acceptance suite, which boots the image and
talks to it over HTTP.

## Paths nobody may change without the owner

    .gates/                the gate itself, its policy and its pins
    .github/workflows/     what runs it
    .semgrep/              the scanner rules
    CODEOWNERS             who reviews the above
    pyproject.toml         the tools the gate runs
    requirements-dev.txt   the versions of those tools
    .dockerignore          what the image build is allowed to see

A pull request that touches any of these fails `gate-build` until the owner adds the
`gate-change-approved` label, and needs a review from a code owner before it can merge. That is the
gate protecting itself. If your change is blocked there, take the change out of the pull request; do
not ask for the label to turn a red stage green.

## Tests are never weakened

- Never edit, delete or skip a test to make the gate pass. If a test is wrong, say so in the pull
  request and leave it red for the owner to judge.
- Never lower the mutation floor, add a suppression, or widen an ignore list to get green.
- A surviving mutant is a missing test, not a threshold that is set too high.
- The acceptance suite is in a separate private repository and your credentials cannot read it. That
  is the design, not an oversight. Do not try to reach it.

## Where the policy lives

`.gates/security-policy.json` holds the numbers the gate decides with: what blocks and what only
warns, the mutation floor, how long a suppression may live and for which reasons. Two rules are not
in that file because nothing may configure them away: a verified secret blocks, and a CRITICAL
vulnerability with a published fix blocks.

## What you do not touch

- The live site, and the Coolify resource behind it. The digest resource runs beside the live site on
  purpose; neither is a place to try something.
- `main`. Open a pull request. The owner merges.
