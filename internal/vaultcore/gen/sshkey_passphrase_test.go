package gen

import (
	"os"
	"strings"
	"testing"
)

const encPassphrase = "correct horse battery staple"

func TestUnlockEncryptedEd25519(t *testing.T) {
	pemText := readFixture(t, "encrypted_ed25519.pem")
	pubLine := strings.TrimSpace(readFixture(t, "encrypted_ed25519.pub"))
	if !IsEncryptedSSHPrivateKey(pemText) {
		t.Fatal("fixture is not detected as encrypted")
	}
	if _, ok := UnlockSSHPrivateKey(pemText, []string{"wrong", ""}); ok {
		t.Fatal("wrong candidates unlocked the key")
	}
	unlocked, ok := UnlockSSHPrivateKey(pemText, []string{"wrong", encPassphrase})
	if !ok {
		t.Fatal("correct candidate did not unlock")
	}
	if IsEncryptedSSHPrivateKey(unlocked) {
		t.Fatal("unlocked PEM is still encrypted")
	}
	insp, err := InspectSSHPrivateKey(unlocked, "enc@example")
	if err != nil {
		t.Fatal(err)
	}
	if insp.PublicKey != pubLine {
		t.Fatalf("public key = %q, want %q", insp.PublicKey, pubLine)
	}
	got, err := InspectSSHPrivateKeyWithPassphrase(pemText, encPassphrase, "enc@example")
	if err != nil {
		t.Fatal(err)
	}
	if got.PublicKey != pubLine || got.KeyFingerprint != insp.KeyFingerprint {
		t.Fatalf("inspect with passphrase = %+v", got)
	}
	if _, err := InspectSSHPrivateKeyWithPassphrase(pemText, "wrong", ""); err == nil {
		t.Fatal("wrong passphrase inspected")
	}
	// Unencrypted keys pass through untouched.
	plain, err := GenerateEd25519SSHKey("plain")
	if err != nil {
		t.Fatal(err)
	}
	if IsEncryptedSSHPrivateKey(plain.PrivateKey) {
		t.Fatal("plain key detected as encrypted")
	}
	out, ok := UnlockSSHPrivateKey(plain.PrivateKey, nil)
	if !ok || out != plain.PrivateKey {
		t.Fatal("unencrypted key was rewritten")
	}
	_ = os.Args
}

func TestGenerateEncryptedEd25519(t *testing.T) {
	k, err := GenerateEd25519SSHKeyWithPassphrase("enc@example", encPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	if !IsEncryptedSSHPrivateKey(k.PrivateKey) {
		t.Fatal("generated key is not encrypted")
	}
	if _, ok := UnlockSSHPrivateKey(k.PrivateKey, []string{"wrong"}); ok {
		t.Fatal("wrong passphrase unlocked generated key")
	}
	unlocked, ok := UnlockSSHPrivateKey(k.PrivateKey, []string{encPassphrase})
	if !ok {
		t.Fatal("generated key does not unlock")
	}
	insp, err := InspectSSHPrivateKey(unlocked, "enc@example")
	if err != nil || insp.PublicKey != k.PublicKey || insp.KeyFingerprint != k.KeyFingerprint {
		t.Fatalf("inspect = %+v, %v", insp, err)
	}
	plain, err := GenerateEd25519SSHKey("plain@example")
	if err != nil {
		t.Fatal(err)
	}
	if IsEncryptedSSHPrivateKey(plain.PrivateKey) {
		t.Fatal("plain generation became encrypted")
	}
}
