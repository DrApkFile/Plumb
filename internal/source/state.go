package source

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// RealmAddress returns the address that holds a realm's coins: the first 20
// bytes of sha256("pkgPath:" + path), in bech32 with the "g" prefix, as the
// chain derives it.
func RealmAddress(pkgPath string) string {
	sum := sha256.Sum256([]byte("pkgPath:" + pkgPath))
	return Bech32("g", sum[:20])
}

// identRe: what plumb asks the node to evaluate is only ever a package-level
// name taken from the code, never free text.
var identRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

// MaxStateValue caps how much of one value is kept.
const MaxStateValue = 2048

// ReadVar asks the node for the current value of a package-level variable
// or constant. It uses the read-only vm/qeval query: nothing is signed and
// nothing is written. The answer is the chain's own rendering of the value.
func (c *Client) ReadVar(ctx context.Context, pkgPath, name string) (string, error) {
	if !identRe.MatchString(name) || !importPathRe.MatchString(pkgPath) {
		return "", errors.New("refusing an odd name")
	}
	b, err := c.Query(ctx, "vm/qeval", []byte(pkgPath+"."+name))
	if err != nil {
		return "", err
	}
	return tidyValue(string(b)), nil
}

// Balance returns an address's coins as the bank module reports them.
func (c *Client) Balance(ctx context.Context, addr string) (string, error) {
	if !strings.HasPrefix(addr, "g1") || len(addr) > 64 || strings.ContainsAny(addr, "/?# ") {
		return "", errors.New("refusing an odd address")
	}
	b, err := c.Query(ctx, "bank/balances/"+addr, nil)
	if err != nil {
		return "", err
	}
	s := strings.Trim(strings.TrimSpace(string(b)), `"`)
	if s == "" {
		s = "nothing"
	}
	return clipValue(s), nil
}

var typedValueRe = regexp.MustCompile(`^\((".*"|[-0-9.e]+|true|false|nil) ([\w.*\[\]]+)\)$`)

// tidyValue turns the node's "(\"g1...\" std.Address)" into g1..., and
// "(10 int)" into 10; anything else is kept as rendered, cut to size.
func tidyValue(s string) string {
	s = strings.TrimSpace(s)
	if m := typedValueRe.FindStringSubmatch(s); m != nil {
		s = strings.Trim(m[1], `"`)
	}
	return clipValue(s)
}

func clipValue(s string) string {
	if len(s) > MaxStateValue {
		return s[:MaxStateValue] + fmt.Sprintf("… (%d more bytes)", len(s)-MaxStateValue)
	}
	return s
}

// bech32 (BIP 173), enough to write an address.
const bech32Chars = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

func bech32Polymod(values []byte) uint32 {
	gen := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := uint32(1)
	for _, v := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i := 0; i < 5; i++ {
			if (top>>uint(i))&1 == 1 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}

func Bech32(hrp string, data []byte) string {
	// 8-bit groups to 5-bit groups.
	var five []byte
	acc, bits := 0, 0
	for _, b := range data {
		acc = acc<<8 | int(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			five = append(five, byte(acc>>bits&31))
		}
	}
	if bits > 0 {
		five = append(five, byte(acc<<(5-bits)&31))
	}
	var exp []byte
	for _, c := range hrp {
		exp = append(exp, byte(c>>5))
	}
	exp = append(exp, 0)
	for _, c := range hrp {
		exp = append(exp, byte(c&31))
	}
	pm := bech32Polymod(append(append(exp, five...), 0, 0, 0, 0, 0, 0)) ^ 1
	var sb strings.Builder
	sb.WriteString(hrp)
	sb.WriteByte('1')
	for _, v := range five {
		sb.WriteByte(bech32Chars[v])
	}
	for i := 0; i < 6; i++ {
		sb.WriteByte(bech32Chars[(pm>>uint(5*(5-i)))&31])
	}
	return sb.String()
}

// Status returns the node's latest block height and time, from the
// read-only "status" call.
func (c *Client) Status(ctx context.Context) (int64, time.Time, error) {
	body := []byte(`{"jsonrpc":"2.0","id":"plumb","method":"status","params":{}}`)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Remote, bytes.NewReader(body))
	if err != nil {
		return 0, time.Time{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	res, err := hc.Do(req)
	if err != nil {
		return 0, time.Time{}, err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return 0, time.Time{}, err
	}
	if res.StatusCode != http.StatusOK {
		return 0, time.Time{}, fmt.Errorf("%s answered HTTP %d", c.Remote, res.StatusCode)
	}
	var out struct {
		Result struct {
			SyncInfo struct {
				Height string `json:"latest_block_height"`
				Time   string `json:"latest_block_time"`
			} `json:"sync_info"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return 0, time.Time{}, err
	}
	h, err := strconv.ParseInt(out.Result.SyncInfo.Height, 10, 64)
	if err != nil {
		return 0, time.Time{}, fmt.Errorf("odd height from %s", c.Remote)
	}
	t, err := time.Parse(time.RFC3339Nano, out.Result.SyncInfo.Time)
	if err != nil {
		return 0, time.Time{}, fmt.Errorf("odd time from %s", c.Remote)
	}
	return h, t, nil
}
