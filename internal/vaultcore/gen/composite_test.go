package gen

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func readFixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// A key made by OpenSSH 10.6's ssh-keygen parses, derives the same public
// key, and verifies a signature OpenSSH itself produced.
func TestComposite44OpenSSHInterop(t *testing.T) {
	privPEM := readFixture(t, "composite44_private.pem")
	pubLine := strings.TrimSpace(readFixture(t, "composite44_public.pub"))

	k, err := ParseOpenSSHPrivateKey(privPEM)
	if err != nil {
		t.Fatal(err)
	}
	if k.Type() != AlgoMLDSA44Ed25519 {
		t.Fatalf("type = %q", k.Type())
	}
	gotLine := strings.TrimSpace(string(k.MarshalAuthorizedKey()))
	// The comment differs (the fixture's comment is test@example); compare
	// the key material fields.
	gotParts, wantParts := strings.Fields(gotLine), strings.Fields(pubLine)
	if len(gotParts) < 2 || len(wantParts) < 2 || gotParts[0] != wantParts[0] || gotParts[1] != wantParts[1] {
		t.Fatalf("public key mismatch:\ngot  %s\nwant %s", gotLine, pubLine)
	}
	fp := ssh.FingerprintSHA256(k)
	if !strings.HasPrefix(fp, "SHA256:") {
		t.Fatalf("fingerprint = %q", fp)
	}

	sigHex := strings.TrimSpace(readFixture(t, "composite44_signature.hex"))
	blob, err := hex.DecodeString(sigHex)
	if err != nil {
		t.Fatal(err)
	}
	sig := &ssh.Signature{Format: AlgoMLDSA44Ed25519, Blob: blob}
	// The fixture is an SSHSIG signature (ssh-keygen -Y sign): the data it
	// covers is the SSHSIG structure—magic, namespace, reserved empty
	// string, hash algorithm, and the SHA-512 of the file—not the file
	// itself. Verifying over that structure proves the composite
	// message representative and both component verifications match
	// OpenSSH's implementation.
	h := sha512.Sum512([]byte("hello pq hybrid"))
	var tbs bytes.Buffer
	tbs.WriteString("SSHSIG")
	writeSSHString(&tbs, []byte("pqtest"))
	writeSSHString(&tbs, nil)
	writeSSHString(&tbs, []byte("sha512"))
	writeSSHString(&tbs, h[:])
	if err := k.Verify(tbs.Bytes(), sig); err != nil {
		t.Fatalf("OpenSSH signature does not verify: %v", err)
	}
	if err := k.Verify([]byte("hello pq hybrid"), sig); err == nil {
		t.Fatal("signature verified over the raw file instead of the SSHSIG structure")
	}

	// Marshal round-trips to the same key material.
	remarshaled, err := k.MarshalOpenSSHPrivateKey("test@example")
	if err != nil {
		t.Fatal(err)
	}
	k2, err := ParseOpenSSHPrivateKey(remarshaled)
	if err != nil {
		t.Fatal(err)
	}
	if string(k2.Marshal()) != string(k.Marshal()) {
		t.Fatal("round-tripped key differs")
	}
}

func TestCompositeGenerateRoundTrip(t *testing.T) {
	for _, algo := range []string{AlgoMLDSA44Ed25519, AlgoMLDSA87P384} {
		t.Run(algo, func(t *testing.T) {
			generated, err := GenerateCompositeSSHKey(algo, "roundtrip@example")
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(generated.PublicKey, algo+" ") {
				t.Fatalf("public key = %.40q", generated.PublicKey)
			}
			k, err := ParseOpenSSHPrivateKey(generated.PrivateKey)
			if err != nil {
				t.Fatal(err)
			}
			if k.Type() != algo {
				t.Fatalf("type = %q", k.Type())
			}
			// Inspect derives the same public key and fingerprint.
			insp, err := InspectSSHPrivateKey(generated.PrivateKey, "roundtrip@example")
			if err != nil {
				t.Fatal(err)
			}
			if insp.PublicKey != generated.PublicKey || insp.KeyFingerprint != generated.KeyFingerprint {
				t.Fatalf("inspect mismatch:\n%q\n%q", insp.PublicKey, generated.PublicKey)
			}
			msg := []byte("sign me")
			sig, err := k.Sign(rand.Reader, msg)
			if err != nil {
				t.Fatal(err)
			}
			if sig.Format != algo {
				t.Fatalf("sig format = %q", sig.Format)
			}
			if err := k.Verify(msg, sig); err != nil {
				t.Fatalf("own signature does not verify: %v", err)
			}
			if err := k.Verify([]byte("other"), sig); err == nil {
				t.Fatal("signature verified for a different message")
			}
		})
	}
}

func TestCompositeRejectsGarbage(t *testing.T) {
	for _, bad := range []string{
		"",
		"-----BEGIN OPENSSH PRIVATE KEY-----\naGVsbG8=\n-----END OPENSSH PRIVATE KEY-----\n",
		readFixture(t, "composite44_public.pub"),
	} {
		if _, err := ParseOpenSSHPrivateKey(bad); err == nil {
			t.Fatalf("accepted %q", bad[:min(len(bad), 30)])
		}
	}
}
