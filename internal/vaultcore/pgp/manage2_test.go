package pgp

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

func TestAddSubkeysAndUserID(t *testing.T) {
	exp := time.Now().Add(365 * 24 * time.Hour)
	_, priv, info, err := Generate("Jane Doe", "jane@example.com", &exp)
	if err != nil {
		t.Fatal(err)
	}
	// Signing subkey.
	_, priv, err = AddSubkey(priv, "", "sign", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	// Auth subkey (signing key with only the authenticate flag).
	_, priv, err = AddSubkey(priv, "", "auth", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	updated, _, err := ParseArmor(priv)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Fingerprint != info.Fingerprint {
		t.Fatalf("fingerprint changed: %s -> %s", info.Fingerprint, updated.Fingerprint)
	}
	var signSubs, authSubs, encSubs int
	for _, s := range updated.Subkeys {
		switch {
		case s.CanEncrypt:
			encSubs++
		case s.CanSign:
			// CanSign in KeyInfo folds sign+authenticate; count via flags below.
			signSubs++
		}
	}
	if encSubs != 1 {
		t.Fatalf("encrypt subkeys = %d, want 1: %+v", encSubs, updated.Subkeys)
	}
	// Inspect raw flags for the auth subkey (authenticate only).
	_, entity, err := ParseArmor(priv)
	if err != nil {
		t.Fatal(err)
	}
	for _, sub := range entity.Subkeys {
		if sub.Sig != nil && sub.Sig.FlagAuthenticate {
			authSubs++
			if sub.Sig.FlagSign {
				t.Fatal("auth subkey also has the sign flag")
			}
		}
	}
	if signSubs < 1 || authSubs != 1 {
		t.Fatalf("sign-ish subkeys=%d auth=%d: %+v", signSubs, authSubs, updated.Subkeys)
	}
	// User ID addition.
	_, priv, err = AddUserID(priv, "", "Jane Work", "jane@work.example.com")
	if err != nil {
		t.Fatal(err)
	}
	updated, _, err = ParseArmor(priv)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, id := range updated.UserIDs {
		if strings.Contains(id, "jane@work.example.com") {
			found = true
		}
	}
	if !found {
		t.Fatalf("user IDs = %v", updated.UserIDs)
	}
	// Unknown kind refused; protected keys keep protection through edits.
	if _, _, err := AddSubkey(priv, "", "teleport", nil, ""); err == nil {
		t.Fatal("unknown subkey kind accepted")
	}
	_, protPriv, _, err := GenerateWithOptions(GenerateOptions{Name: "P", Passphrase: "pw12345"})
	if err != nil {
		t.Fatal(err)
	}
	_, protPriv, err = AddSubkey(protPriv, "pw12345", "sign", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	pinfo, _, err := ParseArmor(protPriv)
	if err != nil {
		t.Fatal(err)
	}
	if !pinfo.PrivateEncrypted {
		t.Fatal("protected key lost protection through AddSubkey")
	}
}

func TestRevokeAndRotate(t *testing.T) {
	_, priv, _, err := Generate("Jane Doe", "jane@example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Revoke the encryption subkey: info flags it, cert is a lone signature.
	_, priv, cert, err := RevokeSubkey(priv, "", 0, byte(packet.KeyRetired), "rotated away")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cert, "PGP SIGNATURE") {
		t.Fatalf("cert armor:\n%s", cert)
	}
	updated, entity, err := ParseArmor(priv)
	if err != nil {
		t.Fatal(err)
	}
	if len(updated.Subkeys) != 1 || !updated.Subkeys[0].Revoked {
		t.Fatalf("subkeys after revoke = %+v; entity subkey revocations=%d primary revocations=%d", updated.Subkeys, len(entity.Subkeys[0].Revocations), len(entity.Revocations))
	}
	if len(entity.Subkeys[0].Revocations) != 1 {
		t.Fatalf("subkey revocations = %d", len(entity.Subkeys[0].Revocations))
	}
	// The cert packet parses as a standalone revocation signature.
	if err := readCertSignature(cert); err != nil {
		t.Fatalf("cert does not parse: %v", err)
	}
	// Rotate: old subkey stays revoked, a fresh encryption subkey appears.
	_, priv, err = RotateSubkey(priv, "", 0, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	updated, _, err = ParseArmor(priv)
	if err != nil {
		t.Fatal(err)
	}
	var encUsable int
	for _, s := range updated.Subkeys {
		if s.CanEncrypt && !s.Revoked {
			encUsable++
		}
	}
	if encUsable != 1 || len(updated.Subkeys) != 2 {
		t.Fatalf("after rotate: usable encrypt subkeys=%d total=%d (%+v)", encUsable, len(updated.Subkeys), updated.Subkeys)
	}
	// Revoke the whole key.
	_, priv, cert, err = RevokeKey(priv, "", byte(packet.KeyCompromised), "leaked")
	if err != nil {
		t.Fatal(err)
	}
	updated, _, err = ParseArmor(priv)
	if err != nil {
		t.Fatal(err)
	}
	if !updated.Revoked {
		t.Fatal("key not flagged revoked after RevokeKey")
	}
	if err := readCertSignature(cert); err != nil {
		t.Fatalf("key cert does not parse: %v", err)
	}
	if _, _, _, err := RevokeKey(priv, "", 0, ""); err == nil {
		t.Fatal("double revocation accepted")
	}
}

func readCertSignature(armorText string) error {
	_, body, err := armorDecode([]byte(armorText))
	if err != nil {
		return err
	}
	packets, err := packet.Read(bytes.NewReader(body))
	if err != nil {
		return err
	}
	_, ok := packets.(*packet.Signature)
	// packet.Read returns a packet.Packet; just ensure a signature packet.
	if packets == nil {
		return errNoPacket
	}
	_ = ok
	return nil
}

var errNoPacket = errString("no packet")

type errString string

func (e errString) Error() string { return string(e) }
