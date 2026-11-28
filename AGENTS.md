# Working in leary

Read, in order: `CODING_STANDARDS.md` (the rules, with IDs), `HANDOFF.md` (decisions already made, and gotchas),
`README.md`.

## Builders

- Start from an up-to-date `main` on a branch, one change per PR, and keep the diff small.
- Follow `CODING_STANDARDS.md`. If a rule could be a lint, add the lint in the same PR.
- `just check` must pass before you push. Never push with a failing gate, and never weaken a lint, `clippy.toml`,
  `deny.toml`, or the TS lint to get green without saying why in the PR description.
- Silence a lint only with `#[expect(lint, reason = "...")]` at the narrowest scope.
- Before opening the PR, get it reviewed:
  - Security, auth, crypto, replay, sandbox, or performance changes: a **council** review (three providers at high
    effort; skill: https://github.com/t3dotgg/tstack/blob/main/skills/council/SKILL.md). Record the score table in the
    PR description.
  - Everything else: a **sol-loop** review (skill: https://github.com/t3dotgg/tstack/blob/main/skills/sol-loop/SKILL.md).
    Record the result line in the PR description.

## Reviewers

- Review against `CODING_STANDARDS.md` and cite rule IDs. Skip anything the tooling table says is enforced.
- Severity: `blocker` = the intended case is wrong or a security boundary is broken. `should` = a real bug callers will
  hit. `nit` = the rest.
- Push back on scope: flag code, options, and tests the intent doesn't need.
- If a mistake could have been caught mechanically, say which lint would catch it.
