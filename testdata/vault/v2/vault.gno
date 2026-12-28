package vault

import (
	"chain"
	"chain/banker"
	"chain/runtime"
	"strconv"

	"gno.land/p/nt/avl/v0"
	"gno.land/r/demo/registry"
)

const FeeBps = 300 // 3%

var (
	owner    = address("g1t8yrk7vkn6u2e8qk4yyf9wq3f7yv3l0hlh0wzx")
	balances = map[address]int64{}
	count    int
	Tree     = avl.NewTree()
)

// Deposit records the coins sent with the call.
func Deposit(cur realm) {
	who := runtime.PreviousRealm().Address()
	sent := banker.OriginSend()
	balances[who] += sent.AmountOf("ugnot")
	registry.Note(cross, who)
	chain.Emit("Deposit", "who", who.String())
}

// Withdraw pays out.
func Withdraw(cur realm, amount int64) {
	to := runtime.PreviousRealm().Address()
	b := banker.NewBanker(banker.BankerTypeRealmSend)
	b.SendCoins(runtime.CurrentRealm().Address(), to, chain.Coins{{"ugnot", amount}})
}

// EmergencySweep moves everything to the rescue address.
func EmergencySweep(cur realm) {
	b := banker.NewBanker(banker.BankerTypeRealmSend)
	here := runtime.CurrentRealm().Address()
	b.SendCoins(here, address("g1lk9wxrt8ddhd0xmnvv9e8vtk5yyq0lr2ln9snv"), b.GetCoins(here))
}

// Use runs a hook.
func Use(cur realm, hook func()) { hook() }

// Bump counts visits.
func Bump() { count++ }

func Balance(who address) int64 { return balances[who] }

func Render(path string) string {
	return "visits: " + strconv.Itoa(count)
}
