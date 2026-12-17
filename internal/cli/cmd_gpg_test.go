package cli

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/txchen/govault/internal/vaultcore/pgp"
)

func TestGPGCommands(t *testing.T) {
	g := newGV(t)
	g.login()

	pub, priv, _, err := pgp.GenerateWithOptions(pgp.GenerateOptions{
		Name: "Jane Doe", Email: "jane@example.com", Passphrase: "keypw",
	})
	if err != nil {
		t.Fatal(err)
	}
	fields := []map[string]any{
		{"name": pgp.FieldPublic, "value": pub, "type": 0},
		{"name": pgp.FieldPrivate, "value": priv, "type": 1},
		{"name": pgp.FieldPassphrase, "value": "keypw", "type": 1},
	}
	raw, err := json.Marshal(map[string]any{
		"type": 2, "name": "Jane GPG", "secureNote": map[string]any{"type": 0}, "fields": fields,
	})
	if err != nil {
		t.Fatal(err)
	}
	out := g.mustRun("create", "item", base64.StdEncoding.EncodeToString(raw))
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(out), &created); err != nil || created.ID == "" {
		t.Fatalf("create = %q, %v", out, err)
	}
	g.mustRun("sync")

	dir := t.TempDir()
	msgFile := filepath.Join(dir, "msg.txt")
	if err := os.WriteFile(msgFile, []byte("hello gv gpg\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Sign (passphrase-protected key unlocked via the stored field).
	sig := g.mustRun("gpg", "sign", created.ID, "--file", msgFile)
	if !strings.Contains(sig, "BEGIN PGP SIGNATURE") {
		t.Fatalf("sign output = %q", sig)
	}
	sigFile := filepath.Join(dir, "msg.sig")
	if err := os.WriteFile(sigFile, []byte(sig), 0o600); err != nil {
		t.Fatal(err)
	}
	verified := g.mustRun("gpg", "verify", created.ID, "--file", msgFile, "--signature", sigFile)
	if !strings.Contains(verified, "Signature valid.") {
		t.Fatalf("verify = %q", verified)
	}
	// Tampered message fails verification.
	badFile := filepath.Join(dir, "bad.txt")
	if err := os.WriteFile(badFile, []byte("tampered\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := g.run("gpg", "verify", created.ID, "--file", badFile, "--signature", sigFile); r.code != 1 {
		t.Fatalf("tampered verify = %+v", r)
	}
	// Encrypt then decrypt round-trip.
	ct := g.mustRun("gpg", "encrypt", created.ID, "--file", msgFile)
	if !strings.Contains(ct, "BEGIN PGP MESSAGE") {
		t.Fatalf("encrypt output = %q", ct)
	}
	ctFile := filepath.Join(dir, "msg.gpg")
	if err := os.WriteFile(ctFile, []byte(ct), 0o600); err != nil {
		t.Fatal(err)
	}
	plain := g.mustRun("gpg", "decrypt", created.ID, "--file", ctFile)
	if plain != "hello gv gpg\n" {
		t.Fatalf("decrypt = %q", plain)
	}
	// Decrypt to a file.
	dst := filepath.Join(dir, "plain.txt")
	g.mustRun("gpg", "decrypt", created.ID, "--file", ctFile, "--output", dst)
	data, err := os.ReadFile(dst)
	if err != nil || string(data) != "hello gv gpg\n" {
		t.Fatalf("decrypt --output = %q, %v", data, err)
	}
	if r := g.run("gpg", "bogus", created.ID); r.code != 1 || !strings.HasPrefix(r.err, "`gpg`") {
		t.Fatalf("bogus subcommand = %+v", r)
	}
	if r := g.run("gpg", "sign"); r.code != 1 || !strings.Contains(r.err, "was not provided") {
		t.Fatalf("missing id = %+v", r)
	}
}
