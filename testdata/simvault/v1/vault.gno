package vault

import (
	"chain"
	"chain/banker"
)

var (
	owner address = "g1jg8mtutu9khhfwc4nxmuhcpftf0pajdhfvsqf5"
	fee   int64   = 30
)

func onlyOwner(cur realm) {
	if cur.Previous().Address() != owner {
		panic("only owner")
	}
}

// Withdraw pays the owner.
func Withdraw(cur realm, amount int64) {
	if cur.Previous().Address() != owner {
		panic("only owner")
	}
	banker.NewBanker(banker.BankerTypeRealmSend, cur).SendCoins(cur.Address(), cur.Previous().Address(), chain.Coins{{"ugnot", amount}})
}

// SetOwner hands the vault over.
func SetOwner(cur realm, a address) {
	if cur.Previous().Address() != owner {
		panic("only owner")
	}
	owner = a
}

// SetFee changes the fee.
func SetFee(cur realm, f int64) {
	if cur.Previous().Address() != owner {
		panic("only owner")
	}
	fee = f
}

func Fee() int64 { return fee }

func Render(path string) string { return "vault" }
