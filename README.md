# plumb

**See what changed between two versions of a gno.land realm before you trust the new one.**

On gno.land a realm is never upgraded in place. Each version is published
under a new path (`.../app/v1`, `.../app/v2`), and users are asked to move to
it. gnoweb shows one version's source at a time, so the only way to see what
changed has been to open both and compare them by eye
([gnolang/gno#6455](https://github.com/gnolang/gno/issues/6455)).

`plumb` reads both versions, straight from the chain or from a folder, and
prints:

1. **What to read first:** the changes that affect who can do what and where
   money goes, ranked high, medium or low.
2. **The file list:** what was added, removed or changed.
3. **The full line diff** of every changed file.

```
$ plumb testdata/vault/v1 testdata/vault/v2

Comparing testdata/vault/v1 (gno.land/r/demo/vault)
       → testdata/vault/v2 (gno.land/r/demo/vault/v2)
Files: 2 → 2 (0 added, 0 removed, 2 changed)

What to read first: 4 high, 5 medium, 1 low
  HIGH   Access checks gone: Withdraw  PL06 vault.gno:32
         The old Withdraw refused some callers (if caller/owner); the new one has no such check. Check that anyone calling it now is still allowed to.
  HIGH   New function: EmergencySweep  PL01 vault.gno:39
         EmergencySweep is new and callable in a transaction. It moves coins (SendCoins). Signature: (realm)
  HIGH   New hard-coded address: g1lk9wxrt8ddhd0xmnvv9e8vtk5yyq0lr2ln9snv  PL08 vault.gno:42
         This address was not in the old version. Find out whose it is and what power it gets (admin, treasury, fee receiver).
  HIGH   Stopped crossing: Bump  PL04 vault.gno:49
         Bump no longer takes `cur realm`. Other realms can now call it without crossing into this realm, so check it cannot change this realm's state for them.
  MEDIUM New import: gno.land/r/demo/registry  PL07 vault.gno:10
  ...
```

The sample realms are in `testdata/vault`. Point it at chain paths and the
header also shows who deployed each version.

It only reads. It never signs, sends or holds anything, and it needs no key.

## Install

With Go 1.22 or newer:

```sh
go install github.com/DrApkFile/plumb/cmd/plumb@latest
```

Or build from a checkout:

```sh
git clone https://github.com/DrApkFile/plumb && cd plumb
go build -o plumb ./cmd/plumb
```

It has no dependencies outside Go's standard library.

## Use

```sh
# two versions on chain (mainnet by default)
plumb gno.land/r/demo/vault/v1 gno.land/r/demo/vault/v2

# short forms and gnoweb links work too
plumb r/demo/vault/v1 https://gno.land/r/demo/vault/v2

# what you are about to deploy, against what is live
plumb gno.land/r/me/app/v1 ./app

# another network
plumb -remote https://rpc.test12.testnets.gno.land:443 r/me/app/v1 r/me/app/v2

# a Markdown report for a pull request, an issue or a forum post
plumb -format markdown -summary r/me/app/v1 ./app > review.md

# machine-readable
plumb -format json r/me/app/v1 r/me/app/v2 | jq '.findings[] | select(.severity=="high")'
```

Each of `OLD` and `NEW` is a local directory, or a package path on chain. A
path that exists on disk is read from disk; the header says which (`local` or
`on chain`).

| Flag | Default | What it does |
|---|---|---|
| `-remote` | `https://rpc.gno.land:443` (or `$PLUMB_REMOTE`) | node to read on-chain packages from |
| `-height` | `0` (latest) | read on-chain packages at a block height |
| `-format` | `text` | `text`, `markdown` or `json` |
| `-summary` | off | findings and file list only, no line diffs |
| `-context` | `3` | lines of context around each change |
| `-tests` | off | also show line diffs of `_test.gno` and filetests (they are always counted) |
| `-fail-on` | `none` | exit with code 3 when a finding is at or above `high`, `medium`, `low` or `info` |
| `-color` | `auto` | `auto`, `always` or `never` (`NO_COLOR` is respected) |
| `-domain` | `gno.land` | chain domain for short paths |
| `-timeout` | `60s` | time limit for reading from the node |

Exit codes: `0` done, `3` findings at or above `-fail-on`, `2` bad arguments,
`1` any other error.

### In CI

Compare what a pull request would deploy against what is live, and fail the
job on a high finding:

```yaml
- run: go install github.com/DrApkFile/plumb/cmd/plumb@latest
- run: plumb -fail-on high -format markdown gno.land/r/me/app/v1 ./gno/r/me/app >> "$GITHUB_STEP_SUMMARY"
```

## What it checks

Findings come from comparing the two versions' code, not from running it.

| Rule | Level | Change |
|---|---|---|
| PL01 | high / medium / low | New function. High when a transaction can call it (or it writes state) and it moves coins or tokens, or its name says admin or money (`Withdraw`, `Mint`, `Pause`, `SetFee`, `…Owner`). Low for read-only helpers. |
| PL02 | low | A function callers use was removed or unexported. |
| PL03 | low | Signature changed (parameter names are ignored). |
| PL04 | high | A function stopped taking `cur realm`, or now writes the realm's state without it: other realms may be able to change that state through it ([gnolang/gno#6654](https://github.com/gnolang/gno/issues/6654)). |
| PL05 | high | An existing function starts moving coins (`SendCoins`, `IssueCoin`, `RemoveCoin`, `NewBanker`) or tokens (`Transfer`, `Mint`, `Burn`, …). |
| PL06 | high / low | A check that refuses callers is gone (an `if` on the caller, owner or admin that panics or returns, or an `Assert…`, `require…`, `WithPermission` or authz call). High when none is left, here or in the helpers of the package the function calls; low when others remain. |
| PL07 | high / medium / low | New import. High for `unsafe`, medium for another realm. |
| PL08 | high / medium | A hard-coded `g1…` address appears that was not there before. |
| PL09 | medium / low | A constant or starting value changed. Medium for names like fee, rate, ratio, cap, limit, delay, owner. |
| PL10 | medium | Realm state handed out: a new exported pointer or map variable, or a function that newly returns a pointer or map. |
| PL11 | medium | A transaction function now takes a function from its caller. |
| PL12 | low | The `gno` language version in `gnomod.toml` changed. |
| PL13 | info | A file the Go parser could not read (for example newer Gno syntax) was read with a simpler scanner; its findings say "approximate". |
| PL14 | high | Invisible or text-direction characters in source, which can make code read differently from how it runs ("Trojan Source"). |
| PL15 | medium | The new version was deployed by a different address than the old one. |

Test files never produce findings.

## Limits, plainly

- **A finding is a place to read, not a verdict.** A clean result does not mean
  the new version is safe; it means none of these patterns changed. Read the
  diff, and get a real audit for anything that holds funds.
- **It trusts the node you point it at.** The code you see is whatever that
  node returns. Use a node you trust, over `https`; the tool warns about plain
  `http` to anything but your own machine.
- It reads code, so it cannot see changes in stored state, parameters set by
  governance, or realms that the new version calls.
- Names matter to some rules (`owner`, `admin`, `Withdraw`). A realm that
  names things unusually can hide a change from them, and an ordinary name can
  raise a false alarm.

Text output escapes control and hidden characters, so a hostile package
cannot rewrite your terminal. Files over 2 MiB, more than 500 files, and node
answers over 8 MiB are refused, and very large rewrites fall back to a
whole-file diff instead of running out of memory.

## Development

```sh
go test ./...
# also read every package in a gno checkout
PLUMB_CORPUS=/path/to/gno/examples go test -run Corpus -v ./internal/analyze/
# and against a real node, e.g. `gnoland start -lazy`
PLUMB_LIVE_RPC=http://127.0.0.1:26657 go test -run Live ./cmd/plumb/
```

The line diff is a dependency-free Myers implementation, checked against a
reference LCS, by applying its own patches, and against `patch(1)`.

Built by [Imara Labs](https://useimara.xyz). MIT licence.
