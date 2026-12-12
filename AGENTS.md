# Project Agents.md Guide

This is a [MoonBit](https://docs.moonbitlang.com) project.

You can browse and install extra skills here:
<https://github.com/moonbitlang/skills>

## Project Structure

- MoonBit packages are organized per directory; each directory contains a
  `moon.pkg` file listing its dependencies. Each package has its files and
  blackbox test files (ending in `_test.mbt`) and whitebox test files (ending in
  `_wbtest.mbt`).

- In the toplevel directory, there is a `moon.mod` file listing module
  metadata.

## Coding convention

- MoonBit code is organized in block style, each block is separated by `///|`,
  the order of each block is irrelevant. In some refactorings, you can process
  block by block independently.

- Try to keep deprecated blocks in file called `deprecated.mbt` in each
  directory.

## Tooling

- `moon fmt` is used to format your code properly.

- `moon ide` provides project navigation helpers like `peek-def`, `outline`, and
  `find-references`. See $moonbit-agent-guide for details.

- `moon info` is used to update the generated interface of the package, each
  package has a generated interface file `.mbti`, it is a brief formal
  description of the package. If nothing in `.mbti` changes, this means your
  change does not bring the visible changes to the external package users, it is
  typically a safe refactoring.

- In the last step, run `moon info && moon fmt` to update the interface and
  format the code. Check the diffs of `.mbti` file to see if the changes are
  expected.

- Run `moon test` to check tests pass. MoonBit supports snapshot testing; when
  changes affect outputs, run `moon test --update` to refresh snapshots.

- Prefer `assert_eq` or `assert_true(pattern is Pattern(...))` for results that
  are stable or very unlikely to change. For snapshot tests that record
  structured debugging output, derive `Debug` and use `debug_inspect`, rather
  than deriving `Show` for debugging. For solid, well-defined results (e.g.
  scientific computations), prefer assertion tests. You can use
  `moon coverage analyze > uncovered.log` to see which parts of your code are
  not covered by tests.

## The toolchain moves, and CI follows it

Both workflows read `vars.MOONBIT_VERSION` and pass it to the installer as
`MOONBIT_INSTALL_VERSION`. The variable is empty, which means CI installs
whatever the current release is. That is deliberate: `cli.moonbitlang.com`
only serves `latest` and `nightly` as aliases, so there is no immutable
version string to pin to. A `MOONBIT_VERSION` set to a dated build such as
`0.1.20261102` fails the install step with HTTP 403 — that build is no longer
hosted.

The consequence is that a `moonbitlang/core` API change lands on this
repository without warning. On 2026-11-19 that turned four legs red on a
commit that only touched `runtime/`, because `async` moved:

| Before | After |
| --- | --- |
| `@fs.mkdir(p, allow_exist=true)` | `allow_existing=true` |
| `file.read_exactly_at(n, position=p)` | `file.at(p).read_exactly(n)` |
| `file.write_at(b, position=p)` | `file.at(p).write(b)` |
| `@fs.rmdir(...)` | `@fs.remove(...)` (rmdir is a deprecated alias) |
| `UInt32::trunc_double(d)` | `d.to_uint()` |
| `@http.get(...)` returning a connection | `@http.get_stream(...)`; plain `get` returns a buffered `MessageBody` |
| exhaustive `match @async_rt.platform` | `Platform` is `#non_exhaustive`, needs a `_ =>` arm |

`AGENTS.md` is where that list lives so the next one is a checklist instead
of an archaeology session. When CI goes red on files you did not touch, run
`moon check --target native` locally first: the local toolchain is the same
`latest` that CI just installed once you reinstall, and the error names the
method that moved.

## Errors and the published interface

MoonBit tracks the error effect and `fail(...)` raises it. A **synchronous**
function that calls a raising one has to say so in its signature
(`-> Unit raise`), but an **`async fn` does not**: the error travels through
the async runtime instead. That is what lets a guard be added to a public
async API (`bundle`, `bundle_with_files`, `pack`) without changing
`pkg.generated.mbti` and without a version bump - measured on 2026-11-14, when
the empty `--Files` path was given a message that says what is wrong and
`moon info` left the published interface untouched.

So a new `fail(...)` in a private **sync** helper needs `-> ... raise` on that
helper, and the caller either handles the error or is itself `async`, which is
exempt. Do not add `raise` to the public functions to be safe: that changes
what the users of the package have to write.

The message a user sees is the exception's own text, wrapped by the runtime
(`error: Failure(... FAILED: the message)`). That is the shape every other
refusal of the tool already has, so a new refusal does not need a special
path of its own.

## Reading the static analyzers

Two published analyzers are run over this repository, and both are worth
running:

```sh
moonx riantr/moonbit_static_analysis@latest      # actionable findings
moonx riantr/LunaFlow@latest analyze --dir .     # CFG, taint, slices
```

Neither is the last word: **`moon check` is the referee.** It is the only
thing here that says whether code is reachable and whether a value is used.
A finding the compiler does not confirm is a false positive of the analyzer,
not a defect of the code, and the code is not to be bent to satisfy it.

- **Dead code at a string slice.** `LunaFlow` reports every statement that
  returns a slice (`text[0:end]`, `p[:i]`, `p[i+1:]`, `body[0:w]`) as
  unreachable. The slice is not modelled, the statement is shredded into
  pieces, and the pieces inherit the deadness of the `return`. There are five
  such sites — cli.mbt, keystore.mbt, platform.mbt twice and progress.mbt —
  and every one of them is now run by a test: the directory of a path, the
  passphrase of a file, the signing key of a key file, the name of a file and
  the truncated line of the bar. The compiler reports no unreachable code
  anywhere.
- **Taint sinks with an index that is in bounds.** `LunaFlow` reports an
  index derived from untrusted input as a sink (`args[i]`, `text[i * 2]`,
  `p[i]`, `text[i]`). The tool says itself that the observed index was inside
  the array. The bounds are provable from the loop condition.
- **A parameter of a `#cfg` stub.** `moonbit_static_analysis` reports a
  parameter of a stub that does nothing as unused. Mark it with a leading
  underscore (`_timeout_ms`): that is the convention the compiler
  understands, it silences the analyzer without changing the interface, and
  it says "deliberately unused" where a `let _ =` would only hide it.
- **A slice whose start is a variable.** `moonbit_static_analysis` reads the
  `name:` inside a slice as a type annotation and gives up with *"expected
  type name"*, so `body[pos:]` does not parse and the file is reported as
  `NOTPARSE` — silently unanalysed, while the summary still says
  `actionable=0`. A constant start (`body[0:]`, `body[0:body.length()]`)
  parses. Build the range with a method instead:
  `data.exact_view(start=from + pos, end=to)` — zero-copy, bounds-checked,
  and an empty range is allowed.

## The release publishes as a GitHub App, not as a person

The release workflow does not upload assets with `GITHUB_TOKEN`. It mints a
short-lived **GitHub App token** and uploads with that, and `GITHUB_TOKEN`
stays read-only. The `release` job is gated by the **`release` environment**,
which carries the App's `RELEASE_APP_CLIENT_ID` (a variable) and
`RELEASE_APP_PRIVATE_KEY` (a secret). The daily *Audit release assets*
workflow reads the repository variable **`RELEASE_APP_LOGIN`**, which is the
App's bot login (`<app-slug>[bot]`).

As of 2026-11-29 the repository holds the `release` environment (required
reviewer `riantr`, deployment restricted to the `v*` tag) and the *Protect
release tags* ruleset (`refs/tags/v*`: no deletion, no force push, admins may
bypass). **The App itself is not created yet**, so a release from master
fails at *release automation is not configured* until it exists, is installed
on this repository, and its Client ID, private key and bot login are set.
Re-checked on 2026-12-12: still no repository variable, no environment variable
and no environment secret, and no App installation on this repository.

Three things about that setup are worth knowing before the next release:

- The environment has a **required reviewer**, so every release waits for an
  approval, and because the environment only allows the `v*` tag, a
  `workflow_dispatch` release is refused. A release is triggered by pushing
  the tag.
- The audit compares **every asset's uploader** with `RELEASE_APP_LOGIN`. The
  releases up to v0.1.31 were published with `GITHUB_TOKEN`, so their assets
  say `github-actions[bot]`; the audit only turns green once a release has
  been published by the App.
- `RELEASE_APP_LOGIN` wants the **App's** login, not `github-actions[bot]`:
  the second would pass the audit today and fail every release after it.
- The audit job has **no checkout step**, so `gh release view` cannot work out
  the repository from a git remote and dies with *not a git repository*. It has
  to ask the API (`gh api repos/$GITHUB_REPOSITORY/releases/latest`). The same
  trap does not bite `release.yml`, because that job checks out the repository
  before it calls `gh`. The audit's third step had never run in production
  before 2026-12-12: every earlier run died at the configuration gate, so the
  variable being right was never enough to make it pass.

The checklist for the whole setup is `GITHUB_RELEASE_SETUP_CHECKLIST.md`.
