package pgp

import (
	"testing"
	"time"
)

func TestGenerateWithPassphraseAndUnlock(t *testing.T) {
	exp := time.Now().Add(365 * 24 * time.Hour)
	_, priv, info, err := GenerateWithOptions(GenerateOptions{
		Name: "Jane Doe", Email: "jane@example.com", ExpiresAt: &exp, Passphrase: "s3cret pass",
	})
	if err != nil {
		t.Fatal(err)
	}
	parsed, _, err := ParseArmor(priv)
	if err != nil {
		t.Fatal(err)
	}
	if !parsed.PrivateEncrypted || parsed.Fingerprint != info.Fingerprint {
		t.Fatalf("parsed = %+v", parsed)
	}
	if _, err := UnlockEntity(priv, "wrong"); err == nil {
		t.Fatal("wrong passphrase unlocked the key")
	}
	if _, err := UnlockEntity(priv, ""); err == nil {
		t.Fatal("empty passphrase unlocked the protected key")
	}
	if _, err := UnlockEntity(priv, "s3cret pass"); err != nil {
		t.Fatalf("right passphrase: %v", err)
	}
	if _, err := ResolveEntity(priv, []string{"nope", "s3cret pass"}); err != nil {
		t.Fatalf("resolve with candidates: %v", err)
	}
	unlocked, err := UnlockArmor(priv, []string{"s3cret pass"})
	if err != nil {
		t.Fatal(err)
	}
	plain, _, err := ParseArmor(unlocked)
	if err != nil {
		t.Fatal(err)
	}
	if plain.PrivateEncrypted || plain.Fingerprint != info.Fingerprint {
		t.Fatalf("unlocked = %+v", plain)
	}
}

func TestSetPassphraseAndExpiryOnProtectedKey(t *testing.T) {
	exp := time.Now().Add(365 * 24 * time.Hour)
	_, priv, info, err := GenerateWithOptions(GenerateOptions{Name: "Jane", Email: "jane@example.com", ExpiresAt: &exp, Passphrase: "old pass"})
	if err != nil {
		t.Fatal(err)
	}
	// Change passphrase; the old one stops working.
	_, priv, err = SetPassphrase(priv, "old pass", "new pass")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UnlockEntity(priv, "old pass"); err == nil {
		t.Fatal("old passphrase still works after change")
	}
	if _, err := UnlockEntity(priv, "new pass"); err != nil {
		t.Fatalf("new passphrase: %v", err)
	}
	// Wrong old passphrase is refused.
	if _, _, err := SetPassphrase(priv, "old pass", "x"); err == nil {
		t.Fatal("passphrase change accepted a wrong old passphrase")
	}
	// Expiry change on the protected key keeps protection and fingerprint.
	want := info.Created.Add(30 * 24 * time.Hour)
	_, priv, err = SetExpiryWithPassphrase(priv, "new pass", &want)
	if err != nil {
		t.Fatal(err)
	}
	updated, _, err := ParseArmor(priv)
	if err != nil {
		t.Fatal(err)
	}
	if !updated.PrivateEncrypted || updated.Fingerprint != info.Fingerprint {
		t.Fatalf("after expiry = %+v", updated)
	}
	if updated.Expires == nil || !updated.Expires.Equal(want) {
		t.Fatalf("expires = %v, want %v", updated.Expires, want)
	}
	// Never-expires is reachable on a protected key too.
	_, priv, err = SetExpiryWithPassphrase(priv, "new pass", nil)
	if err != nil {
		t.Fatal(err)
	}
	updated, _, err = ParseArmor(priv)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Expires != nil {
		t.Fatalf("expires = %v, want never", updated.Expires)
	}
	// Removing protection leaves a plain key.
	_, priv, err = SetPassphrase(priv, "new pass", "")
	if err != nil {
		t.Fatal(err)
	}
	plain, _, err := ParseArmor(priv)
	if err != nil {
		t.Fatal(err)
	}
	if plain.PrivateEncrypted {
		t.Fatal("key still protected after passphrase removal")
	}
}

func TestSetSubkeyExpiry(t *testing.T) {
	_, priv, info, err := Generate("Jane Doe", "jane@example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(info.Subkeys) != 1 {
		t.Fatalf("subkeys = %+v", info.Subkeys)
	}
	want := info.Subkeys[0].Created.Add(90 * 24 * time.Hour)
	_, priv, err = SetSubkeyExpiry(priv, "", 0, &want)
	if err != nil {
		t.Fatal(err)
	}
	updated, _, err := ParseArmor(priv)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Subkeys[0].Expires == nil || !updated.Subkeys[0].Expires.Equal(want) {
		t.Fatalf("subkey expires = %v, want %v", updated.Subkeys[0].Expires, want)
	}
	if updated.Expires != nil {
		t.Fatalf("primary expires = %v, want unchanged (never)", updated.Expires)
	}
	if _, _, err := SetSubkeyExpiry(priv, "", 7, &want); err == nil {
		t.Fatal("out-of-range subkey index accepted")
	}
}

func TestGenerateAlgorithms(t *testing.T) {
	for _, tc := range []struct {
		algo string
		name string
		bits int
	}{
		{"rsa2048", "RSA", 2048},
		{"ecdsa256", "ECDSA", 256},
		{"ecdsa384", "ECDSA", 384},
	} {
		_, _, info, err := GenerateWithOptions(GenerateOptions{Name: "Alg", Algorithm: tc.algo})
		if err != nil {
			t.Fatalf("%s: %v", tc.algo, err)
		}
		if info.Algorithm != tc.name || info.Bits != tc.bits {
			t.Errorf("%s: got %s %d bits, want %s %d", tc.algo, info.Algorithm, info.Bits, tc.name, tc.bits)
		}
	}
	if _, _, _, err := GenerateWithOptions(GenerateOptions{Algorithm: "rot13"}); err == nil {
		t.Fatal("unknown algorithm accepted")
	}
}
