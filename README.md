# plumb

**Compare two versions of a gno.land realm and see the risky changes first.**

[![ci](https://github.com/DrApkFile/plumb/actions/workflows/ci.yml/badge.svg)](https://github.com/DrApkFile/plumb/actions/workflows/ci.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

On gno.land a realm is never upgraded in place. Each version is published at a
new path (`app/v1`, `app/v2`) and users are asked to move their funds to it.
gnoweb shows one version at a time, so checking what changed has meant reading
both side by side ([gnolang/gno#6455](https://github.com/gnolang/gno/issues/6455)).

plumb reads both versions, from the chain or from a folder, and tells you what
to read first: lost access checks, new ways for money to leave, new admin
powers, changed fees, swapped imports and hidden characters. It only reads. It
never signs, sends or holds anything, and it needs no key.

![plumb comparing two versions of a sample realm](docs/demo.gif)

## Why

A one-word rename can hide a lost check. In this upgrade the diff looks like
tidying:

```diff
 func Withdraw(cur realm, amount int64) {
-	caller := runtime.PreviousRealm().Address()
-	if caller != owner {
-		panic("only owner")
-	}
+	to := runtime.PreviousRealm().Address()
 	b := banker.NewBanker(banker.BankerTypeRealmSend)
-	b.SendCoins(runtime.CurrentRealm().Address(), caller, chain.Coins{{"ugnot", amount}})
+	b.SendCoins(runtime.CurrentRealm().Address(), to, chain.Coins{{"ugnot", amount}})
 }
```

plumb puts it at the top:

```
  HIGH   Access checks gone: Withdraw  PL06 vault.gno:32
         The old Withdraw refused some callers (if caller != owner); the new one has no check on who is calling, here or in the helpers of this package it calls. Check that anyone calling it now is still allowed to.
```

## Quick start

```sh
go install github.com/DrApkFile/plumb/cmd/plumb@latest   # Go 1.22 or newer

plumb gno.land/r/demo/vault/v1 gno.land/r/demo/vault/v2  # two versions on chain
plumb gno.land/r/me/app/v1 ./app                         # what you are about to deploy, against what is live
```

Each version is a local folder, a package path, a short form (`r/me/app/v1`)
or a pasted gnoweb link. Mainnet is the default node.

## Example

A real run on the sample realms in [`testdata/vault`](testdata/vault):

```
$ plumb -summary testdata/vault/v1 testdata/vault/v2

Comparing testdata/vault/v1 (local, module gno.land/r/demo/vault)
       → testdata/vault/v2 (local, module gno.land/r/demo/vault/v2)
Files: 2 → 2 (0 added, 0 removed, 2 changed)

What to read first: 4 high, 5 medium, 1 low
  HIGH   Access checks gone: Withdraw  PL06 vault.gno:32
  HIGH   New function: EmergencySweep  PL01 vault.gno:39
         EmergencySweep is new and callable in a transaction. It moves coins (SendCoins). It has no check on who may call it. Signature: (realm)
  HIGH   New hard-coded address: g1lk9wxrt8ddhd0xmnvv9e8vtk5yyq0lr2ln9snv  PL08 vault.gno:42
  HIGH   Stopped crossing: Bump  PL04 vault.gno:49
  MEDIUM New import: gno.land/r/demo/registry  PL07 vault.gno:10
  MEDIUM Constant changed: FeeBps  PL09 vault.gno:13
         FeeBps was 30 and is now 300.
  MEDIUM Exported pointer, slice or map: Tree  PL10 vault.gno:19
  MEDIUM New function: Use  PL01 vault.gno:46
  MEDIUM Takes a function or interface from the caller: Use  PL11 vault.gno:46
  LOW    New import: gno.land/p/nt/avl/v0  PL07 vault.gno:9

Files
  changed  gnomod.toml  +1 -1
  changed  vault.gno  +23 -11
```

Most explanation lines are left out here to keep it short; plumb prints one
under every finding. Without `-summary` it also prints the full line diff of
every changed file.

For a realm read from the chain, the header also shows who deployed each
version, and an **On chain now** section shows the coins each version holds
and the live values of who is in charge, fees, limits and pause switches.

## More ways to run it

```sh
plumb r/demo/vault/v1 https://gno.land/r/demo/vault/v2                     # short forms and gnoweb links
plumb -remote https://rpc.test12.testnets.gno.land:443 r/me/app/v1 r/me/app/v2  # another network
plumb -format markdown -summary r/me/app/v1 ./app > review.md              # for a pull request or forum post
plumb -format json r/me/app/v1 r/me/app/v2 | jq '.findings[] | select(.severity=="high")'
plumb -simulate r/me/app/v1 ./app                                          # also run both versions (needs gno)
plumb -check-remote https://other-node.example:443 r/me/app/v1 r/me/app/v2 # cross-check a second node
```

### In CI

Compare what a pull request would deploy against what is live, and fail the
job on a high finding:

```yaml
- run: go install github.com/DrApkFile/plumb/cmd/plumb@latest
- run: plumb -fail-on high -format markdown gno.land/r/me/app/v1 ./gno/r/me/app >> "$GITHUB_STEP_SUMMARY"
```

Exit codes: `0` done, `3` a finding at or above `-fail-on`, `2` bad arguments,
`1` any other error.

## What it checks

Each finding is ranked high, medium or low. "Entry point" means a function a
transaction or another realm can call.

**Who can do what**

| Rule | Flags |
|---|---|
| PL06 | A check that refuses callers was removed, weakened (`!=` became `==`), put under a new condition (an outer `if`, a `switch` case, a time or block-height test), replaced by one that doesn't read the caller, or moved into a package plumb can't read. Also when a check reads the same but a helper it calls (`isOwner`, `keyring.Holds`, a function variable, a library method after a version bump) now does something else. |
| PL16 | Who is in charge is set differently: a new or changed assignment to the variable a check compares the caller with, including in `init`, through a helper, a local copy, a returned pointer (`*ownerRef() = x`), a map passed to a helper, or a setter method (`keeper.Assign(x)`). |
| PL04 | A function that changes state or moves funds stopped taking `cur realm`, so other realms can call it without crossing. |
| PL17 | Code that checks or writes now identifies the caller by `OriginCaller`, which a realm in between can ride on. |
| PL20 | Read from the chain: the two live versions disagree on who is in charge. |

**Money**

| Rule | Flags |
|---|---|
| PL01 | A new entry point, high when it can move coins or tokens or its name says admin or money; it says when nothing checks the caller. |
| PL05 | An entry point newly reaches a coin call (`SendCoins`, a sending banker) or a token call (`Transfer`, `Mint`, `Approve`), here or inside an imported package plumb read. |
| PL18 | Numbers, coin names or operators changed in code that pays (`1%` became `10%`, `+` became `-`), or an entry point now pays an amount its caller chooses. |

**Settings and state**

| Rule | Flags |
|---|---|
| PL09 | A constant or starting value changed, or a function newly changes a limit, fee or switch. Settings are learned from use: a value a check compares, a switch a check reads, or a number used in the maths of code that pays. |
| PL10 | Realm state handed out: a new exported pointer, slice or map, or a function that newly returns one. |
| PL19 | A new method on a stored type changes the value it is called on without taking `cur realm`. |
| PL11 | An entry point now takes a function or interface from its caller. |

**Code it depends on**

| Rule | Flags |
|---|---|
| PL07 | A new import: high when a package is swapped for another publisher's under the same name, medium for a new realm or a new version of a package that paying code uses. |
| PL08 | A `g1…` address that wasn't in the old code (low when it only appears in page text). |
| PL14 | New invisible or text-direction characters ("Trojan Source"). |
| PL15 | A different address deployed the new version (from the chain's record, never a folder's claim). |
| PL12 | The `gno` language version changed. |

**API surface:** PL02 a function callers use was removed. PL03 a signature
changed. PL13 a file was read with a simpler scanner (newer syntax).

**From the extra options:** PL21 a difference the simulator found, PL22 a
difference between nodes.

Test files never raise findings, except hidden characters (PL14).

## Flags that matter

| Flag | Default | What it does |
|---|---|---|
| `-remote` | `https://rpc.gno.land:443` (or `$PLUMB_REMOTE`) | node to read on-chain packages from |
| `-format` | `text` | `text`, `markdown` or `json` |
| `-summary` | off | findings and file list only, no line diffs |
| `-fail-on` | `none` | exit with code 3 on a finding at or above `high`, `medium`, `low` or `info` |
| `-state` | on | show coins held and live values of who is in charge, fees, limits and pause switches |
| `-deps` | `auto` | read imported packages to follow checks and payments into them: `auto`, `node`, `off`, or a folder laid out like gno's `examples/` |
| `-check-remote` | | up to 3 other nodes, comma-separated, to read the same code and values from |
| `-simulate` | off | run both versions in a local Gno VM and compare what they do |
| `-gno` | `gno` on `PATH` | the gno command `-simulate` uses; take the version that matches the chain |
| `-height` | `0` (latest) | read on-chain packages at a block height |

Also `-context`, `-tests`, `-color`, `-domain`, `-timeout`, `-sim-calls`,
`-sim-depth` and `-sim-keep`. Run `plumb -h` for all of them.

## Simulation

With `-simulate`, plumb copies both versions into a throwaway folder, writes Gno
tests that call every exported crossing function, and runs them with your
`gno test`, offline. Nothing is signed or sent, and the coins exist only in the
test.

- **Callers:** the deployer, the admin (from the chain's live value or the
  code), a stranger, and another realm calling through. The stranger's address
  and the test's path change on every run, so a realm can't spot the test.
- **Inputs:** typical, zero, large, negative and edge values, plus the strings
  and numbers the code compares against, written as literals or constants.
- **Calls in a row:** set-once checks (call twice), raise-then-use (same inputs),
  admin-then-stranger, and chains of up to four calls within a budget.
- **Times and chains:** the dates and block heights written in the code, just
  before and after each, the chain ids it checks, and now, in a week, a year
  and five years.

It compares who got through, how many coins moved and what came back:

```
$ plumb -simulate -summary testdata/simvault/v1 testdata/simvault/v2
[…]
  Who got through on a fresh realm (old/new; yes = at least one call went through):
    SetFee: deployer no/no, admin:owner yes/yes, stranger no/no, realm no/no
    SetOwner: deployer no/yes, admin:owner yes/yes, stranger no/yes, realm no/yes
    Withdraw: deployer no/no, admin:owner yes/yes, stranger no/no, realm no/no

What to read first: 2 high
  HIGH   Lets in a caller it refused before: SetOwner  PL21
  HIGH   Access checks gone: SetOwner  PL06 vault.gno:28
```

A run that fails, stops at its time limit, or gives a result in only one
version is reported as a medium finding, so it never looks like a clean result.

## Reading from the chain

plumb reads source with the node's `vm/qfile` query, live values with
`vm/qeval`, and balances with `bank/balances`. All are read-only.
`-check-remote` asks up to three more nodes for the same versions, imported
packages and values, and reports any difference.

## How well it's tested

Measured on December 29, 2026:

- **gno's own history:** on 709 real before/after pairs, every truly new admin
  or money function (9 of 9) was flagged. In a reviewed sample, 32 of the 35
  findings were worth reading.
- **Planted bugs:** 14 kinds of risky edit planted in the 67 example realms were
  caught 92 to 100 percent of the time, and 168 harmless edits raised nothing
  above low.
- **Five independent reviews:** all 111 cases written to slip past plumb are
  flagged at medium or high (one needs a node). Of 25 harmless refactors meant
  to cause false alarms, 23 raise nothing above low.
- **Simulator alone:** catches 18 of the latest 25 attack cases, and gave no
  false alarm in 30 harmless runs.

## Limits

- **A finding is a place to read, not a verdict.** A clean report means none
  of these patterns changed, not that the new version is safe. Get a real
  audit for anything that holds funds.
- **It can't prove two rewritten helpers do the same thing.** An equivalent
  rewrite of a check helper is still flagged, at medium.
- **It can't catch nodes that all lie the same way.** `-check-remote` catches
  one lying node; nothing read-only can catch every node lying together.
- **Maths is compared, not understood.** A changed number or operator in paying
  code is flagged; plumb doesn't work out the new amount.
- **Imports are followed six levels and 120 packages deep.** Past that, a check
  or payment is reported by name only.
- **Names are a backup.** Who is in charge, limits and fees are learned from
  use, but PL01's admin names, check-call names and methods plumb can't read
  still go by name.
- **The simulation is a test, not the chain:** no gas or storage deposit, coins
  issued from nothing, inputs and dates from a list, chains of at most four
  calls, and only `ugnot` measured. A backdoor that needs a secret value is
  never found by trying. The code comparison is the main check.
- It can't see changes made by governance, or what the realms a new version
  calls will do with their own state.

plumb treats the code it reads as hostile: control and hidden characters are
escaped in its output, symbolic links and odd file names are refused, sizes are
capped, and the simulator's output carries a random marker per run so the code
under test can't fake a result.

## Contributing

Issues and pull requests are welcome. Before sending a change:

```sh
go vet ./... && go test ./...
PLUMB_CORPUS=/path/to/gno/examples go test -run Corpus ./internal/analyze/   # every gno example package
PLUMB_GNO=$(which gno) PLUMB_GNOROOT=/path/to/gno go test -run RunWithGno ./internal/sim/
```

plumb has no dependencies outside Go's standard library.

## Licence

MIT. Built by [Imara Labs](https://useimara.xyz).
