package state

import (
	"testing"
	"time"

	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/pgp"
)

func gpgProtectedCipher(t *testing.T, passphrase string) *Cipher {
	t.Helper()
	_, priv, info, err := pgp.GenerateWithOptions(pgp.GenerateOptions{
		Name: "Jane Doe", Email: "jane@example.com", Passphrase: passphrase,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = info
	c := &Cipher{ID: "gpg1", Type: api.CipherTypeSecureNote, Name: "Jane", SecureNote: &SecureNote{}}
	for _, f := range pgp.SplitChunked(pgp.FieldPrivate, priv, 1) {
		c.Fields = append(c.Fields, CustomField{Name: f.Name, Value: f.Value, Type: f.Type})
	}
	return c
}

func TestResolveGPGPrivateKeyCandidates(t *testing.T) {
	// Unprotected keys resolve with no candidates.
	_, priv, _, err := pgp.Generate("Jane", "jane@example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	plain := &Cipher{ID: "p", Type: api.CipherTypeSecureNote, SecureNote: &SecureNote{},
		Fields: []CustomField{{Name: pgp.FieldPrivate, Value: priv, Type: 1}}}
	if _, ok := ResolveGPGPrivateKey(plain, nil); !ok {
		t.Fatal("unprotected key did not resolve")
	}

	c := gpgProtectedCipher(t, "key pass")
	login := &Cipher{ID: "login1", Type: api.CipherTypeLogin, Login: &Login{Password: "key pass"}}
	byID := map[string]*Cipher{login.ID: login}

	// No passphrase anywhere: locked.
	if _, ok := ResolveGPGPrivateKey(c, byID); ok {
		t.Fatal("protected key resolved without a passphrase")
	}
	// Stored passphrase on the item unlocks it.
	c.Fields = append(c.Fields, CustomField{Name: pgp.FieldPassphrase, Value: "key pass", Type: 1})
	if got := StoredGPGPassphrase(c); got != "key pass" {
		t.Fatalf("StoredGPGPassphrase = %q", got)
	}
	unlocked, ok := ResolveGPGPrivateKey(c, byID)
	if !ok {
		t.Fatal("stored passphrase did not unlock")
	}
	if info, _, err := pgp.ParseArmor(unlocked); err != nil || info.PrivateEncrypted {
		t.Fatalf("unlocked armor: err=%v encrypted=%v", err, info != nil && info.PrivateEncrypted)
	}
	// Without the stored field, a linked login's password unlocks it.
	c.Fields = c.Fields[:len(c.Fields)-1]
	c.Fields = append(c.Fields, CustomField{Name: "govault.link.1", Value: "govault://cipher/login1"})
	if _, ok := ResolveGPGPrivateKey(c, byID); !ok {
		t.Fatal("linked login password did not unlock")
	}
	// A hidden linked login never contributes its (blanked) password.
	login.HidePassword = true
	login.Login.Password = ""
	if _, ok := ResolveGPGPrivateKey(c, byID); ok {
		t.Fatal("hidden login unlocked the key")
	}
	_ = time.Now
}
