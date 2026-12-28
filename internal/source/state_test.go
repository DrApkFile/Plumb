package source

import "testing"

func TestRealmAddress(t *testing.T) {
	// Reference values from gno's own DerivePkgBech32Addr.
	for p, want := range map[string]string{
		"gno.land/r/gnoland/blog": "g1n2j0gdyv45aem9p0qsfk5d2gqjupv5z536na3d",
		"gno.land/r/demo/vault":   "g1x2huf5aapx4zt2ugpsk07kn4s52ksn8ec0cg6g",
	} {
		if got := RealmAddress(p); got != want {
			t.Errorf("%s: %s, want %s", p, got, want)
		}
	}
}

func TestTidyValue(t *testing.T) {
	for in, want := range map[string]string{
		`("g1n2j0gdyv45aem9p0qsfk5d2gqjupv5z536na3d" .uverse.address)`: "g1n2j0gdyv45aem9p0qsfk5d2gqjupv5z536na3d",
		`(10 int)`:                     "10",
		`(true bool)`:                  "true",
		`(struct{...} gno.land/p/x.T)`: `(struct{...} gno.land/p/x.T)`,
	} {
		if got := tidyValue(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
