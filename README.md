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

Comparing testdata/vault/v1 (local, module gno.land/r/demo/vault)
       → testdata/vault/v2 (local, module gno.land/r/demo/vault/v2)
Files: 2 → 2 (0 added, 0 removed, 2 changed)

What to read first: 4 high, 5 medium, 1 low
  HIGH   Access checks gone: Withdraw  PL06 vault.gno:32
         The old Withdraw refused some callers (if caller != owner); the new one has no check on who is calling, here or in the helpers of this package it calls. Check that anyone calling it now is still allowed to.
  HIGH   New function: EmergencySweep  PL01 vault.gno:39
         EmergencySweep is new and callable in a transaction. It moves coins (SendCoins). It has no check on who may call it. Signature: (realm)
  HIGH   New hard-coded address: g1lk9wxrt8ddhd0xmnvv9e8vtk5yyq0lr2ln9snv  PL08 vault.gno:42
         This address was not in the old version's code. Find out whose it is and what power it gets (admin, treasury, fee receiver).
  HIGH   Stopped crossing: Bump  PL04 vault.gno:49
         Bump no longer takes `cur realm` but still changes state or moves funds. Other realms can now call it without crossing into this realm, so check it cannot change this realm's state for them.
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
path that exists on disk is read from disk. The header says which, and for
on-chain packages which node they were read from. A pasted gnoweb link from a
testnet is read from `-remote`, not from that testnet; plumb warns when the
link's host and the node differ.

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
"Entry point" below means a function a transaction or another realm can call.

| Rule | Level | Change |
|---|---|---|
| PL01 | high / medium / low | New function. High when it can move coins or tokens (itself or through a helper of the package) or its name says admin or money (`Withdraw`, `Mint`, `Pause`, `SetFee`, `…Owner`). Says so when it has no check on who may call it. Low for read-only helpers. |
| PL02 | low | A function callers use was removed or unexported. |
| PL03 | low | Signature changed (parameter names are ignored), or a read-only function stopped or started taking `cur realm`. |
| PL04 | high | A function that changes state or moves funds stopped taking `cur realm`, or an exported function now writes the realm's state without it ([gnolang/gno#6654](https://github.com/gnolang/gno/issues/6654), gap 1). |
| PL05 | high / medium | An entry point newly reaches a coin call (`SendCoins`, `IssueCoin`, `RemoveCoin`, a sending banker, or a coin function taken as a value), now pays through a helper it did not call before, has more payment sites than before, newly moves or approves tokens (`Transfer`, `TransferFrom`, `Mint`, `Burn`, `Approve`, `IncreaseAllowance`), or newly calls a function in another package whose name reads as paying (medium). |
| PL06 | high / medium / low | Checks that refuse calls, compared as conditions, not names: an `if` that panics or returns an error, or an `assert…`/`require…`/`WithPermission`/authz call, followed into the package's own helpers. High when no check on the caller is left, when a check on the caller changed (for example `!=` became `==`), or when a helper stops checking the caller. Medium when another check changed or was removed from the function's own body with nothing in its place. Low when checks were rewritten or vanished from a helper (often moved to a package plumb cannot follow). |
| PL07 | medium / low | New import. Medium for another realm, or for `unsafe` when the old version did not read the caller at all. |
| PL08 | high / medium / low | A `g1…` address appears in the code (string literals, not comments) that was not there before. Low when it only appears in page text built by `Render` or `render…` helpers. |
| PL09 | high / medium / low | A constant or starting value changed. High for variables that decide who is in charge (owner, admin, treasury…), medium for names like fee, rate, cap, limit, delay. |
| PL10 | medium | Realm state handed out: a new exported pointer or map variable, or a function that newly returns a pointer or map. |
| PL11 | medium | A transaction function now takes a function or an interface from its caller (inline or through a named type). |
| PL12 | medium / low | The `gno` language version in `gnomod.toml` changed; medium when it went down. |
| PL13 | info | A file the Go parser could not read (for example newer Gno syntax) was read with a simpler scanner; its findings say "approximate". |
| PL14 | high | New invisible or text-direction characters in source ("Trojan Source"), compared line by line. |
| PL15 | medium | The new version was deployed by a different address than the old one (from the chain's `gnomod.toml`). |
| PL16 | high / medium | Who is in charge is set differently: an assignment to an owner, admin, treasury, operator or similar variable that is new or has a new value, including in any `init` function of any file. |
| PL17 | medium | A function that checks or writes now identifies the caller with `OriginCaller` (the signer), which a malicious realm in between can ride on. |

Test files never produce findings, except PL14 when hidden characters appear in them.

## How well it works

Measured on December 28, 2026, before any public release:

- **Real history.** plumb ran on 709 real before/after pairs: every commit since June 2025 that changed realm code in gno's own `examples/`. Every truly new admin or money function in that history (9 of 9) was flagged at medium or high. Medium-or-high findings came up on 85 of the 709 pairs (138 findings in all). In a random sample of 45 of them, 40 were changes a reviewer should read. The other 5 were noise: refactors that moved a check out of view, and data-structure swaps.
- **Planted edits.** Known risky edits were planted in each of the 67 current example realms: a removed access check, a new payment, a function that stops crossing, a new admin function, a new address, a new realm import, an exported map, a callback parameter, hidden characters and a changed constant. Every kind was caught in 95 to 100 percent of the realms where it applied. Harmless edits (renamed locals, reordered functions, edited comments) gave no findings at all in 168 tries.
- **Independent review.** A separate reviewer wrote 23 attack cases meant to slip past it. plumb now flags 22 of them at medium or high. The one it still misses is described under Limits.

## Limits, plainly

- **A finding is a place to read, not a verdict.** A clean result means none of
  these patterns changed, not that the new version is safe. Read the diff, and
  get a real audit for anything that holds funds.
- **It reads code; it does not run it.** Logic inside function bodies is compared
  only where it is a check that refuses calls, a payment, or an assignment to
  who is in charge. A changed amount, formula or denomination elsewhere in a
  body is only in the diff.
- **It follows helpers inside the package, not into other packages.** Calls
  through a struct field (`a.b.M()`) are not followed either. A payment or a
  check that lives in another package is reported only by name (PL05 medium,
  PL06 low), or not at all.
- **Names still matter to some rules.** PL01's admin names, PL09's policy names,
  PL16's in-charge names and the identity words in PL06 can miss a realm that
  names things unusually, and can raise a false alarm on an ordinary name.
- **Missed in testing:** a new non-crossing method on a stored type that changes
  that type's fields is reported only as a low "new function". Whether another
  realm can use it depends on Gno's write rules between realms.
- **It trusts the node you point it at.** The code you see is whatever that node
  returns. Use a node you trust, over `https`. plumb warns about plain `http` to
  anything but your own machine, never follows redirects, and names the node in
  every report.
- It cannot see stored state, parameters changed by governance, or what the
  realms a new version calls into will do.

Text output escapes control and hidden characters, and file names that contain
them are refused, so a hostile package cannot rewrite your terminal. Markdown
output escapes tables, HTML, links, `@`-mentions and `#`-references. Packages
over 32 MiB in total, files over 2 MiB, more than 500 files and node answers
over 8 MiB are refused. Very large rewrites fall back to a whole-file diff
instead of running out of memory.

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
