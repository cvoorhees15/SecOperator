# SecOperator

SecOperator is a cybersecurity monitoring harness for AI agents. It supervises an agent while the agent works, records what the agent actually does, and decides whether that activity is allowed.

The harness watches four kinds of activity:

- Process execution started by the agent or by tools the agent calls
- Filesystem reads and writes
- Outbound network connections
- Tool and API invocations, including arguments and results that cross the process boundary

Each observation is an event. A policy engine evaluates the event and returns one of three decisions: allow, deny, or alert. Deny stops the activity. Alert lets it continue and records that a human should look. An append-only audit log stores the event and the decision so a later review can reconstruct what the agent did and why it was permitted.

The default decision is deny. A missing policy, a policy that fails to load, or an event the policy does not understand must not become an allow.

Agent output, tool arguments, file paths, hostnames, and shell commands are untrusted input. Validate them before they affect a decision, a path, a dial, or a log line.

## Current tree

```
cmd/secoperator/         CLI entrypoint
cmd/secoperator-debug/   developer CLI; same command catalog as secoperator
deploy/cuckoo/           Cuckoo 2.0.7 API image; listens on 8090 and does not include an analysis guest
Agents.md                project rules for agents working in this repo
.grok/skills/            project skills (commit, review-local)
```

With no arguments the secoperator binary identifies itself. `help` describes its commands. `monitor` runs the supervision loop in `internal/harness` until the process is interrupted. On that command, if the OS keychain has no `secoperator` / `model-provider` record, prompt for OpenAI, Anthropic, or SpaceXAI and then for an API key. Store the record in the keychain. Do not prompt when the record already exists, and do not log the API key. If the keychain has no `secoperator` / `cuckoo` record, prompt for the Cuckoo Sandbox base URL and API token and store that record separately. Send the harness system prompt to the saved model. The model asks for `cuckoo_submit_file`, `cuckoo_submit_url`, and `cuckoo_report`; the harness calls the Cuckoo 2.0.7 API and returns the result. The Cuckoo address and token stay out of the prompt. Start the loop only after the first model call succeeds. Record each tool decision in the user config directory at `secoperator/audit.jsonl` before the call runs. `cmd/secoperator-debug` is a separate command with the same catalog setup: a `[]cli.Command` in `cli.Verbs` order, overview text from `cli.WriteUsage`, and one help entry from `cli.WriteCommandHelp`. It uses the same keychain records and the same model and Cuckoo calls. `update` asks for those same inputs again, stores them in place of the saved records, and does not start the loop. When a verb is added to the regular command, add it to `cli.Verbs` and handle it in both `cmd/secoperator` and `cmd/secoperator-debug`. `internal/observe` reports executable files created, overwritten, or renamed inside the session root after the session starts, and the harness hands each change to the model. A file is executable when any execute bit is set, or when its header is a script shebang or a PE, ELF, or Mach-O header. The harness rejects `cuckoo_submit_file` for any other file. Process and network collectors are not implemented yet. Put them in `internal/observe` when you add them. Do not invent a second layout.

```
cmd/secoperator/         command wiring only; keep policy and I/O out of main
cmd/secoperator-debug/   developer command; same verbs, developer behavior
internal/cli/            verb list and usage writing shared by both CLIs
internal/provider/       model provider prompt and OS keychain record
internal/cuckoo/         Cuckoo Sandbox 2.0.7 client and its keychain record
internal/model/          send the harness prompt to OpenAI, Anthropic, or SpaceXAI
internal/harness/        run one agent session; system-prompt.md is the agent's initial instruction
internal/policy/         allow only the three Cuckoo tools; every other tool is denied
internal/audit/          append-only audit log of tool decisions
internal/observe/        collect process, filesystem, network, and tool events
```

`internal` packages stay unimportable outside this module. Export a small API from each package. The command in `cmd/secoperator` wires them together.

## Commands

From the module root:

```
gofmt -w .
go vet ./...
go test ./...
go build -o bin/secoperator ./cmd/secoperator
go build -o bin/secoperator-debug ./cmd/secoperator-debug
go run ./cmd/secoperator help
go run ./cmd/secoperator monitor
go run ./cmd/secoperator update
go run ./cmd/secoperator-debug help
go run ./cmd/secoperator-debug monitor
go run ./cmd/secoperator-debug update
docker compose -f deploy/cuckoo/compose.yaml up --build
```

`docker compose` publishes the Cuckoo API on `127.0.0.1:8090` and stores its working directory in the `cuckoo-cwd` volume. The container has no analysis guest. `CUCKOO_API_TOKEN` in that file must match the Cuckoo token in the OS keychain. An empty token matches an empty keychain token.

`go build` with no arguments compiles only the package in the current directory. The `main` packages are `./cmd/secoperator` and `./cmd/secoperator-debug`, so pass one of those paths. Run `go test -race ./...` when a change shares memory across goroutines or starts a goroutine. Do not commit `bin/` or other build output.

## Security invariants

- Fail closed. Errors in collection, policy, or audit writing are denials, not allows.
- Do not drop security events. If an event cannot be recorded, the action it describes does not proceed.
- Keep audit lines intact. One JSON object per line. A single writer owns the file so concurrent events cannot interleave mid-line.
- Do not log secrets, raw credentials, authorization headers, or environment values. Redact before writing to the audit log or to `log/slog`.
- Bound every external call with a `context.Context` deadline or timeout: process waits, file operations that can block, and network dials.
- Treat agent-supplied paths as untrusted. Clean them and confine them to an explicit root. Reject paths that escape the root after cleaning.
- Do not shell out with a single concatenated command string. Pass argument vectors.

## How to write effective Go

Format every change with `gofmt` before considering it done. Keep import groups in two blocks when third-party imports exist: the standard library, a blank line, then everything else.

### Packages and names

Package names are short, lowercase, and singular, with no underscores. The name appears at every call site, so `policy.Evaluate` is better than `policy.PolicyEvaluate`.

Do not stutter. A type named `Engine` in package `policy` is `policy.Engine`, not `policy.PolicyEngine`.

Exported functions, types, and constants have a doc comment that starts with the declared name.

```go
// Decision is the policy result for one observed event.
type Decision string
```

### Errors

Return errors. Do not panic for I/O failure, policy failure, or bad input. Panic only when the program cannot continue because a programmer invariant is broken.

Wrap errors with local context and `%w` so callers can use `errors.Is` and `errors.As`:

```go
return fmt.Errorf("open audit log: %w", err)
```

Handle an error once. Do not log it and also return it. The caller that stops the operation is the one that reports it.

Check every error. A deferred `Close` error matters on writable files; surface it when the write is part of the audit trail.

### APIs

Pass `context.Context` as the first argument of any function that blocks, starts work, or calls something that does. Do not store a context in a struct. Honor cancellation.

Accept interfaces and return concrete types. Define an interface at the consumer, and keep it small — often one or two methods. Do not declare an interface that has only one implementation and no test fake.

Make the zero value useful when that is honest. An empty `Decision` is not an allow; represent "not decided" explicitly if you need it.

Prefer a struct of collaborators over embedding for reuse. Embedding is for promoting a method set you want callers to see.

If one method on a type uses a pointer receiver, every method on that type uses a pointer receiver.

Use `time.Time` and `time.Duration` in APIs. Do not pass bare integers of milliseconds.

Reach for the standard library before adding a dependency. `log/slog` is the logger. A new module needs a reason that the standard library cannot cover.

Avoid `init` for anything that can fail or that a test needs to replace.

### Concurrency

The function that starts a goroutine is responsible for stopping it. Tie its lifetime to a `context.Context` or to a `sync.WaitGroup` the caller waits on. Do not leave a goroutine blocked on a channel nobody closes.

Share memory by protecting it with a `sync.Mutex`, or confine it to one goroutine. Do not communicate shared state through an unsynchronized package-level variable.

Channels are for ownership transfer and signals. A mutex is the usual choice for a cached map.

### Tests

Write table-driven tests. Use `t.Run` for each case and `t.Helper` in assertion helpers.

Test the external behavior of a package. Put tests that need unexported details in the same package, and tests of the public API in `package foo_test` when the public surface is what you are locking down.

Do not call the network, the clock, or the filesystem without an injected dependency. Pass an `io.Reader`, an `fs.FS`, or a small interface instead.

Compare with `==` and `reflect.DeepEqual`, or with `github.com/google/go-cmp/cmp` if a dependency is already justified. Do not add it for one assertion.

### Comments and control flow

Comments say why, or state an invariant the next reader can get wrong. Do not restate what the code does.

Return early on errors so the success path stays at the left margin. Do not nest the happy path inside `else`.

A nil slice is a valid empty slice. Return a nil slice unless a caller must distinguish "absent" from "empty".

## Skills

- `/commit` creates a git commit. See `.grok/skills/commit/SKILL.md`.
- `/review-local` reviews uncommitted changes. See `.grok/skills/review-local/SKILL.md`.
