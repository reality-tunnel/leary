# AGENTS.md

Read [DESIGN.md](DESIGN.md) and [CODING_STANDARDS.md](CODING_STANDARDS.md) before making changes.

## Principles

- Fight scope creep (YAGNI). Hold to the smallest model that makes the right behavior unsurprising.
- Never put a rule in markdown if tooling (lints, types, tests, scripts) can enforce it deterministically — add the check instead.

## Workflow

- Keep PRs small and focused on one coherent change.
- Run the repo check gate (`just check`, once wired up) before pushing. Never weaken a lint or check without explaining why in the PR description.
- Reserve multi-provider council reviews for security- or boundary-critical changes (Wasm ABI, sandbox limits, snapshot/CAS concurrency, caller isolation). Keep routine changes lightweight.
