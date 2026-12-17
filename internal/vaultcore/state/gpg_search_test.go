package state

import (
	"testing"
	"time"

	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/pgp"
)

func gpgSearchCipher(t *testing.T) (*Cipher, *pgp.KeyInfo) {
	t.Helper()
	exp := time.Now().Add(365 * 24 * time.Hour)
	pub, priv, info, err := pgp.Generate("Jane Doe", "jane@example.com", &exp)
	if err != nil {
		t.Fatal(err)
	}
	c := &Cipher{ID: "gpg1", Type: api.CipherTypeSecureNote, Name: "Unrelated Name", SecureNote: &SecureNote{}}
	for _, f := range pgp.SplitChunked(pgp.FieldPublic, pub, 0) {
		c.Fields = append(c.Fields, CustomField{Name: f.Name, Value: f.Value, Type: f.Type})
	}
	for _, f := range pgp.SplitChunked(pgp.FieldPrivate, priv, 1) {
		c.Fields = append(c.Fields, CustomField{Name: f.Name, Value: f.Value, Type: f.Type})
	}
	c.Fields = append(c.Fields, CustomField{Name: pgp.FieldFingerprint, Value: info.Fingerprint})
	c.Fields = append(c.Fields, CustomField{Name: pgp.FieldPassphrase, Value: "correct horse staple", Type: 1})
	return c, info
}

func TestGPGSearchQualifier(t *testing.T) {
	c, info := gpgSearchCipher(t)
	ciphers := map[string]*Cipher{c.ID: c}
	hidden := func(*Cipher) bool { return false }
	subFPR := ""
	if len(info.Subkeys) > 0 {
		subFPR = info.Subkeys[0].Fingerprint
	}
	for _, q := range []string{
		"gpg:" + info.Fingerprint,
		"gpg:jane@example.com",
		"gpg:Jane Doe",
		"gpg:" + info.KeyID,
		"jane@example.com",
		info.Fingerprint,
	} {
		if subFPR != "" {
			q = q // subkey checked below separately
		}
		if len(searchCiphers(ciphers, q, SearchFilter{}, hidden)) == 0 {
			t.Errorf("query %q: no hits", q)
		}
	}
	if subFPR != "" && len(searchCiphers(ciphers, "gpg:"+subFPR, SearchFilter{}, hidden)) == 0 {
		t.Errorf("query gpg:<subkey fingerprint>: no hits")
	}
	// The key's passphrase is never searchable, plain or qualified.
	// (Quoted phrases: single words fuzzy-match the armor's base64.)
	for _, q := range []string{`"correct horse staple"`, `gpg:"correct horse staple"`} {
		if len(searchCiphers(ciphers, q, SearchFilter{}, hidden)) != 0 {
			t.Errorf("query %q matched the passphrase field", q)
		}
	}
}

func TestGPGCapabilityExpiry(t *testing.T) {
	now := time.Now()
	past := now.Add(-time.Hour)
	future := now.Add(24 * time.Hour)
	info := &pgp.KeyInfo{Subkeys: []pgp.SubkeyInfo{
		{CanEncrypt: true, Expires: &past},
		{CanEncrypt: true, Expires: &future},
		{CanSign: true, Expires: &past},
	}}
	sign, encrypt := info.CapabilityExpired(now)
	if !sign || encrypt {
		t.Fatalf("CapabilityExpired = (%v, %v), want (true, false)", sign, encrypt)
	}
	if info.SubkeyExpiringSoon(now, 48*time.Hour) != true {
		t.Fatal("last usable encryption subkey expires within window: want expiring soon")
	}
	if info.SubkeyExpiringSoon(now, time.Hour) {
		t.Fatal("nothing expires within an hour: want false")
	}
	// A revoked-only capability counts as expired; no subkeys does not.
	info.Subkeys[1].Revoked = true
	_, encrypt = info.CapabilityExpired(now)
	if !encrypt {
		t.Fatal("all encryption subkeys expired or revoked: want encrypt expired")
	}
	if s, e := (&pgp.KeyInfo{}).CapabilityExpired(now); s || e {
		t.Fatal("key without subkeys must not report capability expiry")
	}
}
