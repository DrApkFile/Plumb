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
2. **On chain now:** for a realm read from the chain, the coins it holds and
   the current values of who is in charge, fees, limits and pause switches.
3. **Simulation** (with `-simulate`): both versions run in a local Gno VM with
   the same calls from several callers, at several dates, block heights and
   chain ids, alone and in short chains of calls, and plumb lists what behaves
   differently.
4. **The file list:** what was added, removed or changed.
5. **The full line diff** of every changed file.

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

The sample realms are in `testdata/vault` and `testdata/simvault`. Point it at
chain paths and the header also shows who deployed each version.

It only reads. It never signs, sends or holds anything, and it needs no key.
The simulation runs on your machine, with coins that exist only in the test.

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

# also run both versions with generated calls (needs the gno command)
plumb -simulate r/me/app/v1 ./app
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
| `-state` | on | for realms read from the chain, show coins held and current values of who is in charge, fees, limits and pause switches (read-only queries) |
| `-deps` | `auto` | read imported packages to follow checks and payments into them: `auto` (a local package tree, or the node when a version is on chain), `node`, `off`, or a folder laid out like gno's `examples/` |
| `-simulate` | off | run both versions in a local Gno VM and compare what they do |
| `-gno` | `gno` on `PATH` | the gno command `-simulate` uses; take the version that matches the chain |
| `-sim-calls` | `300` | most generated calls per version |
| `-sim-depth` | `4` | most calls in a row the simulator tries, counting the one under test (1 to 4) |
| `-sim-keep` | | keep the simulation's work folder (must be new or empty) to read the generated tests |
| `-check-remote` | | up to 3 other nodes, comma-separated, to read the same code, imported packages and values from; any difference is reported (PL22) |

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
| PL05 | high / medium | An entry point newly reaches a coin call (`SendCoins`, `IssueCoin`, `RemoveCoin`, a sending banker, or a coin function taken as a value), now pays through a helper it did not call before, has more payment sites than before, newly moves or approves tokens (`Transfer`, `TransferFrom`, `Mint`, `Burn`, `Approve`, `IncreaseAllowance`), here or inside an imported package plumb read, or newly calls a function in an unread package whose name reads as paying (medium). |
| PL06 | high / medium / low | Checks that refuse calls, compared as conditions, not names: an `if` that panics or returns an error, or an `assert…`/`require…`/`WithPermission`/authz call, followed into the package's own helpers and into imported packages plumb read, several levels deep. When a check reads the same but a helper it calls (`isOwner`, a method such as `keyring.Holds`, a function variable, a library method after a version move) now has a different body, that is "check helper changed": high when the new body brings in something new and adds a way to say yes, medium otherwise. The caller is followed through locals and helper parameters, so `who := caller; gate(who)` counts. High when no check on the caller is left, when a check on the caller changed (for example `!=` became `==`), when it now runs only under a new condition (an outer `if`, a `switch` case or an early `return`; a condition on the time or block height is called out), when it was replaced by a check that does not read the caller (`if owner == ""`), or when a helper stops checking the caller. Medium when the check moved into another package, into a call plumb could not read, or when a call into an unread package that was given the caller disappears from code that pays or writes state. Low when it was rewritten on the same holder, renamed (`AssertOwned` → `AssertOwnedBy`), or swapped for gno's own caller-kind check. |
| PL07 | high / medium / low | New import. High when an import is swapped for a different package used under the same name (another publisher or path, also through an alias), so the code reads the same. Medium for another realm, for `unsafe` when the old version did not read the caller, and for a new version of a package that code moving funds uses, when its numbers or maths changed (both versions read) or it could not be read. |
| PL08 | high / medium / low | A `g1…` address appears in the code (string literals, not comments) that was not there before. Low when it only appears in page text built by `Render` or `render…` helpers. |
| PL09 | high / medium / low | A constant or starting value changed (a value moved between its declaration and `init` is no change), or a function newly changes a limit, fee or switch. High for variables that decide who is in charge, and when a function anyone can call now changes a setting. Settings are learned from use: a value compared in a check (also inside a helper the check calls), checked as a switch, or used in the maths of code that pays. Writes are followed through helpers, locals (`p := cfg; p.Keeper = x`), returned pointers (`*ownerRef() = x`), maps and slices passed to a helper that writes them, and methods that change the value they are called on (`keeper.Assign(x)`). |
| PL10 | medium | Realm state handed out: a new exported pointer or map variable, or a function that newly returns a pointer or map. |
| PL11 | medium | A transaction function now takes a function or an interface from its caller (inline or through a named type). |
| PL12 | medium / low | The `gno` language version in `gnomod.toml` changed; medium when it went down. |
| PL13 | info | A file the Go parser could not read (for example newer Gno syntax) was read with a simpler scanner; its findings say "approximate". |
| PL14 | high | New invisible or text-direction characters in source ("Trojan Source"), compared line by line. |
| PL15 | medium | The new version was deployed by a different address than the old one (from the chain's `gnomod.toml`; a local folder's own claim is ignored). |
| PL16 | high / medium | Who is in charge is set differently: an assignment to a variable that decides who may call (learned from the checks, or named owner, admin, treasury, operator…) that is new or has a new value, including in any `init` function and through the same helpers, locals, pointers and setter methods as PL09. A renamed parameter is no change. |
| PL17 | medium | A function that checks or writes now identifies the caller with `OriginCaller` (the signer), which a malicious realm in between can ride on. |
| PL18 | high / medium / low | Numbers, coin names or operators changed inside a function that moves funds, or that sets a fee, limit or who is in charge: `1%` became `10%`, `+` became `-`, `ugnot` became another coin. Numbers in error messages, check conditions (compared as checks) and loop bounds where no money moves are left out. |
| PL19 | high / medium | A new method on a stored type changes the value it is called on without taking `cur realm` (it runs with this realm's authority). High when values of that type are handed out (an exported variable, or a function that returns one), so another realm can call it. |
| PL20 | high | Read from the chain: the value that decides who is in charge differs between the two live versions. |
| PL21 | high / medium / low | From `-simulate`: a caller who was refused before now goes through (high for a stranger or another realm, and it says how many coins moved), a caller allowed before is refused now, the same call moves a different amount, a new function pays or is open to anyone, or a call returns something different. Medium when a simulation was asked for but could not run, stopped at its time limit, or a call produced a result in one version only. |
| PL22 | high / medium / low | From `-check-remote`: another node returned different code for a version or for an imported package (high), could not be read (medium), returned different values, or is far from the main node's height (low). |

Test files never produce findings, except PL14 when hidden characters appear in them.

"Who is in charge" is learned from how a variable is used, not only from its
name: a variable compared with the caller, given to a check together with the
caller, or paid by `SendCoins`, counts, whatever it is called.

## On chain now

For a realm read from the chain, plumb asks the node a few read-only questions
(`vm/qeval` for plain package variables, `bank/balances` for the realm's
address) and shows the answers beside the diff: the coins each version holds,
and the current owner, admin, treasury, fee, limit and pause values. When the
two live versions disagree on who is in charge, that is PL20. Values longer
than 2 KiB are cut. Turn it off with `-state=false`.

## Simulation

With `-simulate`, plumb copies each version into a throwaway folder, writes
Gno tests that call every exported crossing function, and runs them with your
`gno test`, offline:

- **Callers:** the deployer, the admin from the chain's live value (or the
  code's starting value), a stranger, and another realm calling through. The
  stranger's address and the test's package path change on every run, and
  every caller but the realm in between is a plain user account, so a realm
  cannot tell it is being simulated by a fixed address or path.
- **Arguments:** typical, zero, large, negative, one and a million for numbers;
  the caller's own address, someone else's and an empty one for addresses;
  plus strings and numbers the code compares against, written as literals or
  as named constants (`code == recoveryCode`).
- **Calls in a row:** after the single calls, plumb tries each function again
  right after the deployer called it (set-once checks such as `InitOwner`),
  each call a stranger makes right after another call with the same inputs
  (raise a limit, then withdraw that much), each stranger call right after an
  admin call (halt, then try), and chains of up to four calls, repeats
  included, within a budget it reports. Coins sent with an earlier call are
  sent in the chain too.
- **Times and chains:** each call is tried at the dates written in the code
  (just before and after each), at block heights the code compares with, at
  the chain ids it checks (and `gnoland-1` whenever it reads the chain id),
  and now, in a week, a year and five years.
- **Changed inputs:** when a function's inputs changed, its calls are lined up
  with the old ones by name and type, made-up values fill new inputs, and the
  amounts paid are compared; what could not be lined up is listed.
- **State:** both versions start with the same coins. Plain values (owner,
  fee, pause switch) are copied from the chain where it was read; a version
  that is not deployed yet starts from the old version's values, except those
  its own `init` sets.

It then compares, call by call, who got through, how many coins moved and
what was returned, and reports the differences as PL21. A failed run, a run
cut short by its time limit, and a call that produced a result in one
version only are medium findings, so none of them looks like a clean result.

## How well it works

Measured on December 29, 2026, before any public release, with the code as
it is in this repository:

- **Real history.** plumb ran on 709 real before/after pairs: every commit since June 2025 that changed realm code in gno's own `examples/`. Every truly new admin or money function in that history (9 of 9) was flagged at medium or high. Medium-or-high findings came up on 105 of the 709 pairs (235 findings, with imported packages read). An independent reviewer judged a random sample of 45 of an earlier build's findings: 33 were worth reading. Re-run on the same sample after the fixes, 32 of those 33 are still flagged (the one gone was a value moved from `init` into its declaration) and 9 of the 12 noisy ones are gone, so 32 of the 35 left are worth reading. The 3 left are an import used to format proposal text, a renamed type whose methods also changed, and a number moved into `init`.
- **Planted edits.** Known risky edits were planted in each of the 67 current example realms: a removed access check, a new payment, a function that stops crossing, a new admin function, a new address, a new realm import, an exported map, a callback parameter, hidden characters, a changed constant, changed maths, a new setter and a method that writes stored data. Every kind was caught in 92 to 100 percent of the realms where it applied (the misses are numbers inside messages, left out on purpose). Harmless edits (renamed locals, reordered functions, edited comments) raised nothing above low in any of 168 tries.
- **Independent reviews.** Five separate reviews wrote 111 attack cases meant to slip past it: removed checks, look-alike imports, checks hidden under a new condition, time bombs, forged and flooded simulation output, check helpers weakened in every shape (an `if` that returns true, a named result, a method, a function variable, a library method after a version bump), settings and owners changed through helpers, maps, pointers and setter methods, and a simulator that tries to spot it is being tested. The code comparison flags all 111 at medium or high (one needs a node to run). Of 25 harmless refactors the reviewers wrote to cause false alarms, 23 raise nothing above low; the other two, an equivalent rewrite of a check helper and a set-once owner function made safe to call twice, are medium.
- **Simulation.** On the latest review's 25 attack cases, the simulator alone catches 18; on the review before it, all 18 of the cases it was given. On planted edits in up to 10 example realms per kind: a new open payout 10 of 10, an existing function that now pays the caller 7 of 10, a removed check 6 of 10, a new setter 3 of 4, and a new method that writes stored data 0 of 10 (it only calls a realm's top-level functions; PL19 catches those). Every realm built, and harmless edits gave no simulation finding in 30 runs.

## Limits, plainly

- **A finding is a place to read, not a verdict.** A clean result means none of
  these patterns changed and the simulated calls behaved the same, not that the
  new version is safe. Read the diff, and get a real audit for anything that
  holds funds.
- **Maths is compared, not understood.** A changed number or operator in a body
  that moves funds is flagged; plumb does not work out what the new amount is.
  Numbers inside messages are left out on purpose, and loop bounds count only
  where money moves.
- **Imports are followed six levels deep, 120 packages and 4,000 functions at
  most.** Past those caps a check or payment is reported only by name. Calls
  through a struct field (`a.b.M()`) are not followed.
- **Names are a backup, not the main signal.** Who is in charge, limits, fees
  and switches are learned from how the code uses them. Names still decide a
  few things: PL01's admin names for new functions, the check-call names in
  PL06, and whether a method plumb cannot read changes its value (a method
  named like `Assign` or `Resize` counts, one named like `Get` does not).
- **An equivalent rewrite of a check helper is still flagged** (medium), and a
  realm import used for anything besides pages is medium even when it only
  formats text. plumb compares code; it cannot prove two bodies do the same.
- **The simulation is a test, not the chain.** It runs in `gno test`: there is
  no gas and no storage deposit, coins are issued from nothing, and `init` runs
  as the default account. Dates, heights and chain ids are tried from a list
  (the code's own values and a few fixed ones), so a window set by arithmetic
  on a stored time can be missed. Arguments come from a fixed list plus the
  code's own literals and constants; chains stop at four calls and at the
  budget, so a trick that needs five repeats, or one hidden among many
  functions, can be missed; only `ugnot` is measured; at most two admin values
  are tried; only plain values are copied from the chain, not maps, trees or
  structs; and a backdoor that needs a secret value (a hash preimage) is never
  found by trying. The code comparison is the main check; the simulation adds
  evidence.
- **It trusts the node you point it at, less with `-check-remote`.** The code
  and values you see are whatever that node returns. `-check-remote` reads the
  same versions, imported packages and values from up to three other nodes and
  reports any difference, which catches one lying node. If every node you name
  lies the same way, no read-only tool can tell. The simulation's starting
  date and height come from the main node, and packages the simulation loads
  late are not cross-checked. Use nodes you trust, over `https`. plumb warns
  about plain `http` to anything but your own machine, never follows
  redirects, and names the nodes in every report. The simulation runs
  offline, with imports read from the node or your folder, and refuses to run
  when one is missing.
- It cannot see parameters changed by governance, or what the realms a new
  version calls into will do with their own state.

Text output escapes control and hidden characters, error messages from a node
included, and file names that contain them, and symbolic links in a local
folder, are refused, so a hostile package
cannot rewrite your terminal or read files outside its folder. The simulation's
own output lines carry a random marker per run, so the code under test cannot
fake a result. Markdown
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
# and run the simulator with a real gno command
PLUMB_GNO=$(which gno) PLUMB_GNOROOT=/path/to/gno go test -run RunWithGno ./internal/sim/
```

The line diff is a dependency-free Myers implementation, checked against a
reference LCS, by applying its own patches, and against `patch(1)`.

Built by [Imara Labs](https://useimara.xyz). MIT licence.
