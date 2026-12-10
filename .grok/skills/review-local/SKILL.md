---
name: review-local
description: >
  Review uncommitted local changes in SecOperator for correctness, effective
  Go, and cybersecurity issues. Includes staged, unstaged, and untracked
  files. Use when the user asks to review local changes, review my diff,
  review the working tree, or runs /review-local.
---

# Review local changes

Review the working tree. Do not edit, stage, commit, or push.

## Collect the diff

1. Confirm this directory is a git repo with `git rev-parse --is-inside-work-tree`. If it is not, say so and stop.
2. Run `git status --porcelain`. If it is empty, say there are no local changes and stop.
3. Collect both diffs with color disabled:
   - `git -c color.ui=false -c color.diff=false diff`
   - `git -c color.ui=false -c color.diff=false diff --cached`
4. Read each untracked file listed by status. Do not `git add` it.

Read `Agents.md` before judging style or security. Read the surrounding source for every hunk, including callers and types the diff does not show.

## What to look for

Judge the change against the security invariants and the Go rules in `Agents.md`. Report, in this order:

- Bugs: wrong behavior, ignored errors, resource leaks, data races, or a `context.Context` dropped on a call that can block.
- Security: untrusted agent or tool input used as a path, command, or dial; a fail-open policy path; a security event that can be dropped; secrets written to logs or the audit trail; an unbounded external call.
- Missing tests for behavior that can regress, especially policy decisions and path confinement.
- Go that fights the language: stuttering names, panics for ordinary errors, exported API without a doc comment, or a goroutine with no owner for its lifetime.

Skip formatting nits that `gofmt` would fix unless the file is clearly unformatted and was part of the change.

## Report

Lead with a one-paragraph verdict: what the local changes do, and whether they are safe to keep.

Then list findings, highest severity first. Each finding has:

- Severity: `bug`, `security`, or `suggestion`
- File and line
- What is wrong
- How to fix it

If there are no findings, say so. Mention a residual risk only when it is concrete, such as an untested deny path.

Do not invent issues to fill space. Do not modify the tree unless the user asks for a fix.
