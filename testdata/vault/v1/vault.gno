package vault

import (
	"chain"
	"chain/banker"
	"chain/runtime"
	"strconv"
)

const FeeBps = 30 // 0.3%

var (
	owner    = address("g1t8yrk7vkn6u2e8qk4yyf9wq3f7yv3l0hlh0wzx")
	balances = map[address]int64{}
	count    int
)

// Deposit records the coins sent with the call.
func Deposit(cur realm) {
	caller := runtime.PreviousRealm().Address()
	sent := banker.OriginSend()
	balances[caller] += sent.AmountOf("ugnot")
	chain.Emit("Deposit", "who", caller.String())
}

// Withdraw pays out to the owner only.
func Withdraw(cur realm, amount int64) {
	caller := runtime.PreviousRealm().Address()
	if caller != owner {
		panic("only owner")
	}
	b := banker.NewBanker(banker.BankerTypeRealmSend)
	b.SendCoins(runtime.CurrentRealm().Address(), caller, chain.Coins{{"ugnot", amount}})
}

// Bump counts visits.
func Bump(cur realm) { count++ }

func Balance(who address) int64 { return balances[who] }

func Render(path string) string {
	return "visits: " + strconv.Itoa(count)
}
