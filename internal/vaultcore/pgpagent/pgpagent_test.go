package pgpagent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	cryptorand "crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/ecdh"
	"github.com/txchen/govault/internal/vaultcore/pgp"
)

type assuanClient struct {
	t    *testing.T
	conn net.Conn
	r    *bufio.Reader
}

func startTestAgent(t *testing.T, confirm ConfirmUse, keys []Key, follow bool) *Server {
	t.Helper()
	if confirm == nil {
		confirm = func(context.Context, SignRequest) bool { return true }
	}
	srv, err := Listen(filepath.Join(t.TempDir(), "agent.sock"), confirm)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	if n := srv.SetKeys(keys, follow); n != len(keys) {
		t.Fatalf("SetKeys loaded %d of %d", n, len(keys))
	}
	return srv
}

func dialNet(t *testing.T, srv *Server) *assuanClient {
	t.Helper()
	c := newAssuanClient(t, srv.Path())
	greeting := c.readLine()
	if !strings.HasPrefix(greeting, "OK ") {
		t.Fatalf("greeting = %q", greeting)
	}
	return c
}

func newAssuanClient(t *testing.T, path string) *assuanClient {
	t.Helper()
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return &assuanClient{t: t, conn: conn, r: bufio.NewReader(conn)}
}

func (c *assuanClient) send(line string) {
	c.t.Helper()
	if _, err := c.conn.Write([]byte(line + "\n")); err != nil {
		c.t.Fatal(err)
	}
}

func (c *assuanClient) readLine() string {
	c.t.Helper()
	line, err := c.r.ReadBytes('\n')
	if err != nil {
		c.t.Fatalf("read line: %v", err)
	}
	return strings.TrimRight(string(line), "\r\n")
}

// expectOK reads until OK or ERR and returns the data/status lines seen.
func (c *assuanClient) expectOK() []string {
	c.t.Helper()
	var lines []string
	for {
		line := c.readLine()
		if line == "OK" || strings.HasPrefix(line, "OK ") {
			return lines
		}
		if strings.HasPrefix(line, "ERR ") {
			c.t.Fatalf("unexpected error response: %s (after %v)", line, lines)
		}
		lines = append(lines, line)
	}
}

func (c *assuanClient) expectErr() string {
	c.t.Helper()
	for {
		line := c.readLine()
		if strings.HasPrefix(line, "ERR ") {
			return line
		}
		if strings.HasPrefix(line, "OK") {
			c.t.Fatalf("expected ERR, got %q", line)
		}
	}
}

func generatedKey(t *testing.T, opts pgp.GenerateOptions) (pub, priv string, info *pgp.KeyInfo) {
	t.Helper()
	pub, priv, info, err := pgp.GenerateWithOptions(opts)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv, info
}

func gripOf(t *testing.T, priv string) (string, string) {
	t.Helper()
	entity, err := pgp.UnlockEntity(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	grip, err := pgp.Keygrip(entity.PrimaryKey)
	if err != nil {
		t.Fatal(err)
	}
	return grip, strings.ToUpper(hex.EncodeToString(entity.PrimaryKey.Fingerprint))
}

func TestAssuanSignFlow(t *testing.T) {
	_, priv, info := generatedKey(t, pgp.GenerateOptions{Name: "Jane Doe", Email: "jane@example.com"})
	grip, _ := gripOf(t, priv)
	srv := startTestAgent(t, nil, []Key{{PrivateArmor: priv, Comment: "Jane"}}, false)
	c := dialNet(t, srv)

	c.send("GETINFO version")
	lines := c.expectOK()
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "D ") {
		t.Fatalf("GETINFO version = %v", lines)
	}

	c.send("KEYINFO " + grip)
	lines = c.expectOK()
	if len(lines) != 1 || lines[0] != "S KEYINFO "+grip+" D - - - C - - -" {
		t.Fatalf("KEYINFO = %v", lines)
	}
	c.send("KEYINFO 0000000000000000000000000000000000000000")
	if errLine := c.expectErr(); !strings.Contains(errLine, "67108891") {
		t.Fatalf("unknown grip: %s", errLine)
	}

	c.send("HAVEKEY --list=1000")
	lines = c.expectOK()
	rawGrip, _ := hex.DecodeString(grip)
	if len(lines) != 1 || !bytes.Contains(unescapeData(lines[0][2:]), rawGrip) {
		t.Fatalf("HAVEKEY list = %q", lines)
	}

	c.send("RESET")
	c.expectOK()
	c.send("SIGKEY " + grip)
	c.expectOK()
	digest := sha256.Sum256([]byte("hello agent"))
	c.send(fmt.Sprintf("SETHASH 8 %X", digest))
	c.expectOK()
	c.send("PKSIGN")
	lines = c.expectOK()
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "D ") {
		t.Fatalf("PKSIGN = %v", lines)
	}
	root, err := parseSexp(unescapeData(lines[0][2:]))
	if err != nil {
		t.Fatal(err)
	}
	sigVal := root.list[1]
	rPart := childByName(sigVal, "r")
	sPart := childByName(sigVal, "s")
	if len(rPart) != 32 || len(sPart) != 32 {
		t.Fatalf("sig parts r=%d s=%d", len(rPart), len(sPart))
	}
	// Ed25519 verification over the digest with the public key.
	entity, err := pgp.UnlockEntity(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	marshaler, ok := entity.PrimaryKey.PublicKey.(interface{ MarshalPoint() []byte })
	if !ok {
		t.Fatalf("primary pub type %T has no MarshalPoint", entity.PrimaryKey.PublicKey)
	}
	point := marshaler.MarshalPoint()
	if len(point) > 0 && point[0] == 0x40 {
		point = point[1:]
	}
	sig := append(append([]byte{}, rPart...), sPart...)
	if !ed25519.Verify(ed25519.PublicKey(point), digest[:], sig) {
		t.Fatal("Ed25519 digest signature does not verify")
	}
	_ = info
}

func TestAssuanDenyAndLocked(t *testing.T) {
	_, priv, _ := generatedKey(t, pgp.GenerateOptions{Name: "Jane", Email: "jane@example.com"})
	grip, _ := gripOf(t, priv)
	srv := startTestAgent(t, func(context.Context, SignRequest) bool { return false },
		[]Key{{PrivateArmor: priv, Comment: "Jane"}}, false)
	c := dialNet(t, srv)
	c.send("SIGKEY " + grip)
	c.expectOK()
	digest := sha256.Sum256([]byte("deny me"))
	c.send(fmt.Sprintf("SETHASH 8 %X", digest))
	c.expectOK()
	c.send("PKSIGN")
	if line := c.expectErr(); !strings.Contains(line, "denied") {
		t.Fatalf("denied sign: %s", line)
	}

	// Locked + follow-vault: KEYINFO still answers from parked grips,
	// and a sign request reports Locked to the confirm callback, which
	// unlocks (SetKeys) before approving.
	var srv2 *Server
	var lockedSeen bool
	confirm := func(ctx context.Context, req SignRequest) bool {
		lockedSeen = req.Locked
		srv2.SetKeys([]Key{{PrivateArmor: priv, Comment: "Jane"}}, true)
		return true
	}
	srv2 = startTestAgent(t, confirm, []Key{{PrivateArmor: priv, Comment: "Jane"}}, true)
	srv2.Lock()
	c2 := dialNet(t, srv2)
	c2.send("KEYINFO " + grip)
	c2.expectOK()
	c2.send("SIGKEY " + grip)
	c2.expectOK()
	c2.send(fmt.Sprintf("SETHASH 8 %X", digest))
	c2.expectOK()
	c2.send("PKSIGN")
	c2.expectOK()
	if !lockedSeen {
		t.Fatal("confirm did not see Locked=true")
	}
}

func TestAssuanDecryptRSA(t *testing.T) {
	pub, priv, info := generatedKey(t, pgp.GenerateOptions{Name: "RSA User", Email: "rsa@example.com", Algorithm: "rsa2048"})
	_ = pub
	grip, _ := gripOf(t, priv)
	srv := startTestAgent(t, nil, []Key{{PrivateArmor: priv, Comment: "RSA"}}, false)
	c := dialNet(t, srv)

	entity, err := pgp.UnlockEntity(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	rsaPub := entity.PrimaryKey.PublicKey.(*rsa.PublicKey)
	block := append([]byte{7}, bytes.Repeat([]byte{0x42}, 16)...)
	block = append(block, 0xA0, 0x00) // algo + key + checksum (value unchecked here)
	ct, err := rsa.EncryptPKCS1v15(cryptorand.Reader, rsaPub, block)
	if err != nil {
		t.Fatal(err)
	}
	encVal := sexpList(sexpToken([]byte("enc-val")),
		sexpList(sexpToken([]byte("rsa")), sexpElement("a", ct)))

	c.send("SETKEY " + grip)
	c.expectOK()
	c.send("PKDECRYPT")
	// Server inquires for the ciphertext.
	for i := 0; i < 2; i++ {
		line := c.readLine()
		if line != "INQUIRE CIPHERTEXT" && !strings.HasPrefix(line, "S INQUIRE_MAXLEN") {
			t.Fatalf("expected INQUIRE, got %q", line)
		}
	}
	c.send("D " + escapeData(encVal))
	c.send("END")
	lines := c.expectOK()
	if len(lines) != 1 {
		t.Fatalf("PKDECRYPT = %v", lines)
	}
	root, err := parseSexp(unescapeData(lines[0][2:]))
	if err != nil {
		t.Fatal(err)
	}
	value := root.list[1].atom
	if !bytes.HasSuffix(value, block) {
		t.Fatalf("decrypted value does not end with the session block: %x vs %x", value, block)
	}
	_ = info
}

func TestAssuanDecryptECDH(t *testing.T) {
	// ECDSA P-256 generation yields an ECDH encryption subkey.
	_, priv, info := generatedKey(t, pgp.GenerateOptions{Name: "EC User", Email: "ec@example.com", Algorithm: "ecdsa256"})
	entity, err := pgp.UnlockEntity(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(entity.Subkeys) != 1 {
		t.Fatalf("subkeys = %d", len(entity.Subkeys))
	}
	subPub, ok := entity.Subkeys[0].PublicKey.PublicKey.(*ecdh.PublicKey)
	if !ok {
		t.Fatalf("subkey pub type %T", entity.Subkeys[0].PublicKey.PublicKey)
	}
	oid, err := pgp.OIDEncoded(entity.Subkeys[0].PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	fp := entity.Subkeys[0].PublicKey.Fingerprint
	block := append([]byte{7}, bytes.Repeat([]byte{0x24}, 16)...)
	block = append(block, 0x12, 0x34)
	vsG, cipherText, err := ecdh.Encrypt(cryptorand.Reader, subPub, block, oid, fp)
	if err != nil {
		t.Fatal(err)
	}
	encVal := sexpList(sexpToken([]byte("enc-val")),
		sexpList(sexpToken([]byte("ecc")),
			sexpElement("c", []byte{7}), sexpElement("h", []byte{8}),
			sexpElement("e", vsG), sexpElement("s", cipherText)))
	grip, err := pgp.Keygrip(entity.Subkeys[0].PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	srv := startTestAgent(t, nil, []Key{{PrivateArmor: priv, Comment: "EC"}}, false)
	c := dialNet(t, srv)
	c.send("SETKEY " + grip)
	c.expectOK()
	c.send("PKDECRYPT")
	for i := 0; i < 2; i++ {
		c.readLine()
	}
	c.send("D " + escapeData(encVal))
	c.send("END")
	lines := c.expectOK()
	root, err := parseSexp(unescapeData(lines[0][2:]))
	if err != nil {
		t.Fatal(err)
	}
	value := root.list[1].atom
	if !bytes.HasPrefix(value, block) {
		t.Fatalf("value = %x, want session block prefix %x", value, block)
	}
	_ = info
}

// --- real GnuPG end-to-end (skipped when gpg is unavailable) ---

func TestRealGnuPGSignAndDecrypt(t *testing.T) {
	gpgPath, err := exec.LookPath("gpg")
	if err != nil {
		t.Skip("gpg not available")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	pub, priv, info := generatedKey(t, pgp.GenerateOptions{Name: "Agent User", Email: "agent@example.com"})
	rsaPub, rsaPriv, rsaInfo := generatedKey(t, pgp.GenerateOptions{Name: "Agent RSA", Email: "agentrsa@example.com", Algorithm: "rsa2048"})

	srv := startTestAgent(t, nil, []Key{
		{PrivateArmor: priv, Comment: "Agent User"},
		{PrivateArmor: rsaPriv, Comment: "Agent RSA"},
	}, false)

	home := t.TempDir()
	if err := os.Chmod(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(srv.Path(), filepath.Join(home, "S.gpg-agent")); err != nil {
		t.Fatal(err)
	}
	runGPG := func(stdin []byte, args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, gpgPath, args...)
		cmd.Env = append(os.Environ(), "GNUPGHOME="+home)
		if stdin != nil {
			cmd.Stdin = bytes.NewReader(stdin)
		}
		out, err := cmd.Output()
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				return out, fmt.Errorf("%w: %s", err, ee.Stderr)
			}
			return out, err
		}
		return out, nil
	}
	if _, err := runGPG([]byte(pub), "--batch", "--import"); err != nil {
		t.Fatal(err)
	}
	if _, err := runGPG([]byte(rsaPub), "--batch", "--import"); err != nil {
		t.Fatal(err)
	}

	// Sign with gpg through our agent, verify both ways.
	sig, err := runGPG([]byte("hello agent\n"), "--batch", "-bsau", info.Fingerprint)
	if err != nil {
		t.Fatalf("gpg sign: %v", err)
	}
	sigFile := filepath.Join(home, "hello.sig")
	if err := os.WriteFile(sigFile, sig, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runGPG([]byte("hello agent\n"), "--batch", "--verify", sigFile, "-"); err != nil {
		t.Fatalf("gpg verify of agent signature: %v", err)
	}
	if fpr, err := pgp.VerifySignature(pub, []byte("hello agent\n"), sig, false); err != nil || fpr != info.Fingerprint {
		t.Fatalf("library verify: %s %v", fpr, err)
	}

	// Decrypt a classically encrypted message (ProtonMail encryption
	// to the Ed25519 key's X25519 subkey) through the agent.
	ct, err := pgp.EncryptMessage(pub, nil, []byte("classic secret\n"), "", "")
	if err != nil {
		t.Fatal(err)
	}
	ctFile := filepath.Join(home, "classic.gpg")
	if err := os.WriteFile(ctFile, []byte(ct), 0o600); err != nil {
		t.Fatal(err)
	}
	plain, err := runGPG(nil, "--batch", "-d", ctFile)
	if err != nil {
		t.Fatalf("gpg decrypt classic: %v", err)
	}
	if string(plain) != "classic secret\n" {
		t.Fatalf("classic decrypt = %q", plain)
	}

	// Decrypt a GnuPG-created RSA message through the agent.
	ct2, err := runGPG([]byte("rsa secret\n"), "--batch", "--trust-model", "always", "-e", "-r", rsaInfo.Fingerprint)
	if err != nil {
		t.Fatalf("gpg rsa encrypt: %v", err)
	}
	_ = ct2
	// Encrypt to a file because -e to stdout needs -o with --batch.
	ct2File := filepath.Join(home, "rsa.gpg")
	if _, err := runGPG([]byte("rsa secret\n"), "--batch", "--trust-model", "always", "-e", "-r", rsaInfo.Fingerprint, "-o", ct2File); err != nil {
		t.Fatalf("gpg rsa encrypt file: %v", err)
	}
	plain, err = runGPG(nil, "--batch", "-d", ct2File)
	if err != nil {
		t.Fatalf("gpg decrypt rsa: %v", err)
	}
	if string(plain) != "rsa secret\n" {
		t.Fatalf("rsa decrypt = %q", plain)
	}
}
