package detect

import (
	"testing"

	"github.com/Uhudsavasindankacanokcu2/unleak/internal/config"
	"github.com/Uhudsavasindankacanokcu2/unleak/internal/vault"
)

func FuzzMaskString(f *testing.F) {
	f.Add("hello world")
	f.Add("postgres://user:pass12345@db.example.com:5432/app")
	f.Add("Authorization: Bearer abcdef1234567890abcdef")
	f.Add("sk_live_" + "51TestFuzzKey1234567890abcdef")
	f.Fuzz(func(t *testing.T, s string) {
		v := vault.MustNew()
		defer v.Close()
		cfg := config.Default()
		cfg.AutoDotEnv = false
		d, _, err := New(v, cfg, t.TempDir())
		if err != nil {
			return
		}
		_, _ = d.MaskString(s)
	})
}
