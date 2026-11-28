<p align="center">
  <img src="docs/images/icon.png" width="120" alt="Guardian icon"/>
</p>

<h1 align="center">guardian-core</h1>

<p align="center">Cross-platform C++17 rule engine of <strong>Guardian</strong> — a lightweight Endpoint DLP</p>

<p align="center">
  <img src="https://img.shields.io/badge/C%2B%2B-17-00599C?logo=cplusplus&logoColor=white" alt="C++17"/>
  <img src="https://img.shields.io/badge/allocation-free%20paths-guaranteed-blue" alt="allocation-free guarantees"/>
  <img src="https://img.shields.io/badge/coverage-%E2%89%A580%25-brightgreen" alt="coverage gate"/>
</p>

---

Cross‑platform C++17 rule engine of **Guardian**, a lightweight Endpoint DLP, shared by the macOS agent and the Windows server. Also hosts the shared repository tooling (`tooling/`); shared design tokens (`design-tokens/`) are available.

Design: [guardian-macos/docs/superpowers/specs/2026-10-20-guardian-design.md](https://github.com/EugeneHil/guardian-macos/blob/develop/docs/superpowers/specs/2026-10-20-guardian-design.md)


## Repository layout

| Path | Contents |
| --- | --- |
| `include/guardian/` | Public C++17 API: `policy.hpp`, `policy_parser.hpp`, `engine.hpp`, `path.hpp`, `glob.hpp`, `version.hpp` |
| `src/` | Implementation of the `guardian_core` static library |
| `tests/` | GoogleTest suites (`*_test.cpp`), `alloc_test.cpp` (allocation-free guarantees), `test_support.hpp` |
| `scripts/` | `lint.sh`, `coverage.sh`, `coverage_gate.py` |
| `tooling/` | Shared repository tooling (Claude guard hook, GitHub bootstrap and workflows) |
| `docs/adr/` | Architecture decision records |

## Build

Requires CMake 3.25+ and a C++17 compiler. Presets: `macos` and `windows` are built in CI, `linux` is defined but unverified, `coverage` is used by `scripts/coverage.sh`.

```sh
cmake --preset macos
cmake --build --preset macos
```

## Test

```sh
ctest --preset macos --output-on-failure
```

## Lint

```sh
scripts/lint.sh   # clang-format and clang-tidy, warnings are errors
```

## Coverage

```sh
scripts/coverage.sh   # fails below 90 % line coverage
```

## Architecture

```mermaid
flowchart LR
    json["policy JSON"] --> parse["parsePolicy"]
    parse --> policy["Policy"]
    policy --> engine["Engine"]
    request["AccessRequest"] --> engine
    engine --> decision["Decision"]
    server["guardian-server"] -.consumes.-> parse
    bridge["CoreBridge"] -.consumes.-> engine
```

`guardian-server` uses the parser and validator; the macOS agent reaches `Engine` through `CoreBridge`.

## Public API

- `parsePolicy(json)` parses and validates a policy document. It reports every error found as a `ValidationError` (a `path` such as `rules[0].targets[1]` plus a `message`; `$` is used only for document-level errors, and an unknown root-level key is reported at the key name), never throws except `std::bad_alloc`, and returns a `Policy` only when there are no errors. Duplicate object keys are errors (`<object path or $>: duplicate key '<k>'`). Input nested deeper than 64 levels is rejected with `$: nesting too deep`. `describe(error)` formats an error as `<path>: <message>`.
- `Engine(Policy)` is an immutable evaluator and safe to share across threads. `evaluate(request)` normalizes the file path, then returns the first rule that denies, as `Decision{Verdict::Deny, ruleId}`. Otherwise it returns `Verdict::Allow` with an empty `ruleId`. A free `evaluate(policy, request)` is equivalent.
- `Engine::isPotentiallyProtected(path)` is a conservative, allocation-free, `noexcept` prefilter: it never returns `false` for a path that `evaluate` could deny, but may return `true` for paths that end up allowed.
- `matchesProcess`, `normalizePath`, `isCanonicalPath`, `expandTarget`, `globMatch` and `globError` expose the building blocks.

## Policy semantics

- A rule denies when one of its `targets` globs matches the normalized file path and one of its `processes` matchers matches either the accessing process or its responsible process.
- Rules are evaluated in order; the first denying rule wins. If none matches the request is allowed.
- A process matcher is a logical AND of its present fields (`teamId`, `signingId`, `signingIdPrefix`, `path`). A matcher with no fields never matches, and an empty `ProcessInfo` value never matches a present field.
- Paths are normalized lexically: `//` collapsed, `.` dropped, `..` resolved (never above root), trailing `/` dropped, and `/tmp`, `/var`, `/etc` rewritten to `/private/...`.
- Target globs: `*` matches any run of characters within one segment, `**` matches zero or more whole segments, a pattern without a leading `/` (such as `**/.env`) matches at any depth, and `~` expands to `/Users/*`.

## Known limitations

- Matching is case-sensitive.
- `~` covers `/Users/*` only (not `/var/root`); it also matches `/Users/Shared`.
- Targets whose first segment is a wildcard (such as `/*/secret`) never match alias paths like `/tmp/secret`, whose canonical form is `/private/tmp/...`.
- Process matcher `path` values must be canonical (no `.`, `..`, `//`, trailing `/`, or `/tmp`, `/var`, `/etc` alias prefix); use `/private/tmp/...` form.
- The free `evaluate()` copies and recompiles the `Policy` on every call; use `Engine` in hot paths.
- `Engine` expects policies that were validated by `parsePolicy`; hand-built policies are not re-validated.
- `std::bad_alloc` can propagate from the parser and the engine.

## Design tokens

`design-tokens/tokens.json` is the single source of truth for colors (light and dark), typography, spacing and radii. `design-tokens/generate.py` (Python 3.9+, stdlib only) renders it into `design-tokens/generated/tokens.css` and `design-tokens/generated/Tokens.swift` (Swift 6, SwiftUI and AppKit).

```sh
python3 -I -B design-tokens/generate.py            # regenerate both files in place
python3 -I -B design-tokens/generate.py --check    # write nothing; exit 1 if a file is stale or missing
python3 -I -B design-tokens/generate.py --css out/tokens.css --swift out/Tokens.swift
```

Consumers (`guardian-macos`, `guardian-server`) copy `tokens.json` or point `--tokens` at it, regenerate into their own tree with `--css` / `--swift`, and commit the result. Their CI re-runs `generate.py --check` with the same paths to ensure the committed copies match `tokens.json`. Colors are written as `#RRGGBB` and normalised to upper case.

## Roadmap

- Case-insensitive matching
- `/var/root` home directory support
- Content-based rules
- Linux in CI
- Richer matchers
