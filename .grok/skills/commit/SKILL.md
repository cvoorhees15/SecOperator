---
name: commit
description: >
  Create a git commit for SecOperator. Inspect status, the full diff, and
  recent commit style, stage only the intended files, and commit with a
  message that states why the change exists. Use when the user asks to
  commit, write a commit, make a git commit, or runs /commit.
---

# Commit

Create one commit for the work the user asked to commit. Do not push.

## Inspect

Run these from the repo root:

- `git status --porcelain`
- `git diff` and `git diff --cached`, both with `-c color.ui=false -c color.diff=false`
- `git log -8 --oneline`

If status is empty, say there is nothing to commit and stop.

Read the diff before writing the message. Do not commit a change you cannot explain. Follow `Agents.md` when judging whether the change is ready: `gofmt` has been run, and `go test ./...` passes for Go changes. Run those checks when the user asked to commit code that has not been verified in this session.

## Safety

- Do not change git config.
- Do not push, and do not add a remote.
- Do not use `--no-verify` unless the user explicitly asks.
- Do not use `--amend` unless the user explicitly asks, HEAD was created by you in this conversation, and that commit has not been pushed. If a hook fails, fix the problem and make a new commit.
- Do not stage secrets: `.env` files, private keys, tokens, credentials, or kubeconfigs. Leave those unstaged and tell the user.
- Stage only files that belong in this commit. Leave unrelated changes unstaged.
- Do not commit `bin/` or other build output.

## Message

Follow the style of `git log` when history exists. Otherwise:

- Subject line in the imperative mood, at most 72 characters, focused on why.
- A blank line, then a body, when the subject is not enough to understand the change.
- One commit per logical change.

## Commit

Stage chosen paths by name. Commit with a heredoc so the message is exact:

```bash
git add path/to/file
git commit -m "$(cat <<'EOF'
Subject line

Body if needed.
EOF
)"
```

Do not use `git add -A` or `git add .` when the tree has files you have not decided to include.

## Verify

Run `git status --porcelain` after the commit. Report the subject line and anything still unstaged. If the commit command failed, say so and include the hook or git error. Do not claim the commit exists until `git status` shows it.
