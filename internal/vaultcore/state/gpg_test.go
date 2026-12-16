package state_test

import (
	"testing"
	"time"

	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/health"
	"github.com/txchen/govault/internal/vaultcore/pgp"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func gpgCipher(t *testing.T, expiryDays int) *state.Cipher {
	t.Helper()
	exp := time.Now().Add(time.Duration(expiryDays) * 24 * time.Hour)
	pub, priv, info, err := pgp.Generate("Jane Doe", "jane@example.com", &exp)
	if err != nil {
		t.Fatal(err)
	}
	c := &state.Cipher{ID: "gpg1", Type: api.CipherTypeSecureNote, Name: "Jane Doe", SecureNote: &state.SecureNote{}}
	for _, f := range pgp.SplitChunked(pgp.FieldPublic, pub, 0) {
		c.Fields = append(c.Fields, state.CustomField{Name: f.Name, Value: f.Value, Type: f.Type})
	}
	for _, f := range pgp.SplitChunked(pgp.FieldPrivate, priv, 1) {
		c.Fields = append(c.Fields, state.CustomField{Name: f.Name, Value: f.Value, Type: f.Type})
	}
	c.Fields = append(c.Fields, state.CustomField{Name: pgp.FieldFingerprint, Value: info.Fingerprint})
	return c
}

func TestGPGItemStorageRoundTrip(t *testing.T) {
	c := gpgCipher(t, 365)
	if !state.IsGPGItem(c) {
		t.Fatal("not detected as a GPG item")
	}
	pub, priv, fp := state.StoredGPGKeys(c)
	if pub == "" || priv == "" || fp == "" {
		t.Fatalf("stored keys = %q %q %q", pub[:10], priv[:10], fp)
	}
	info, ok := state.GPGInfo(c)
	if !ok || info.Fingerprint != fp {
		t.Fatalf("info = %+v ok=%v", info, ok)
	}
	if state.GPGExpired(c, time.Now()) {
		t.Fatal("fresh key reports expired")
	}
	if !state.GPGExpired(c, time.Now().Add(400*24*time.Hour)) {
		t.Fatal("key is not expired a year later")
	}
	plain := &state.Cipher{Type: api.CipherTypeSecureNote, SecureNote: &state.SecureNote{}}
	if state.IsGPGItem(plain) {
		t.Fatal("plain note detected as GPG")
	}
}

func TestHealthFlagsExpiringGPGKey(t *testing.T) {
	c := gpgCipher(t, 10)
	report := health.Analyze([]*state.Cipher{c}, time.Now())
	if len(report.GPGKeys) != 1 || report.GPGKeys[0].Subtitle != "expiring" {
		t.Fatalf("gpg keys = %+v", report.GPGKeys)
	}
	fresh := gpgCipher(t, 3650)
	report = health.Analyze([]*state.Cipher{fresh}, time.Now())
	if len(report.GPGKeys) != 0 {
		t.Fatalf("fresh key flagged: %+v", report.GPGKeys)
	}
}
