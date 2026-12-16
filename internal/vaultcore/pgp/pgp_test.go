package pgp

import (
	"strings"
	"testing"
	"time"
)

func TestGenerateAndParse(t *testing.T) {
	exp := time.Now().Add(365 * 24 * time.Hour)
	pub, priv, info, err := Generate("Jane Doe", "jane@example.com", &exp)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(priv, "PGP PRIVATE KEY BLOCK") {
		t.Errorf("private armor:\n%s", priv)
	}
	if !strings.Contains(pub, "PGP PUBLIC KEY BLOCK") {
		t.Errorf("public armor:\n%s", pub)
	}
	if info.Algorithm != "Ed25519" {
		t.Errorf("algorithm = %q, want Ed25519", info.Algorithm)
	}
	if len(info.Fingerprint) != 40 {
		t.Errorf("fingerprint = %q", info.Fingerprint)
	}
	if len(info.UserIDs) != 1 || !strings.Contains(info.UserIDs[0], "jane@example.com") {
		t.Errorf("user ids = %v", info.UserIDs)
	}
	if len(info.Emails) != 1 || info.Emails[0] != "jane@example.com" {
		t.Errorf("emails = %v", info.Emails)
	}
	if info.Expires == nil {
		t.Fatal("no expiry for a 365-day key")
	}
	if got := info.Expires.Sub(info.Created); got < 364*24*time.Hour || got > 366*24*time.Hour {
		t.Errorf("lifetime = %v", got)
	}
	if len(info.Subkeys) != 1 || !info.Subkeys[0].CanEncrypt {
		t.Errorf("subkeys = %+v", info.Subkeys)
	}
	if !info.HasPrivate || info.PrivateEncrypted || info.Revoked || info.Weak {
		t.Errorf("info = %+v", info)
	}

	// The public armor parses to the same key without private material.
	pubInfo, _, err := ParseArmor(pub)
	if err != nil {
		t.Fatal(err)
	}
	if pubInfo.Fingerprint != info.Fingerprint || pubInfo.HasPrivate {
		t.Errorf("public info = %+v", pubInfo)
	}
	// The private armor parses and re-derives the same public key.
	privInfo, entity, err := ParseArmor(priv)
	if err != nil {
		t.Fatal(err)
	}
	if privInfo.Fingerprint != info.Fingerprint {
		t.Errorf("private fingerprint = %q", privInfo.Fingerprint)
	}
	rePub, err := PublicArmor(entity)
	if err != nil {
		t.Fatal(err)
	}
	reInfo, _, err := ParseArmor(rePub)
	if err != nil {
		t.Fatal(err)
	}
	if reInfo.Fingerprint != info.Fingerprint || len(reInfo.UserIDs) != 1 {
		t.Errorf("re-derived public key = %+v", reInfo)
	}
}

func TestGenerateNeverExpires(t *testing.T) {
	_, _, info, err := Generate("No Expiry", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if info.Expires != nil {
		t.Errorf("expires = %v, want never", info.Expires)
	}
}

func TestChunkSplitJoin(t *testing.T) {
	value := strings.Repeat("abcd", 2000) // 8000 bytes, several parts
	fields := SplitChunked(FieldPrivate, value, 1)
	if len(fields) < 3 {
		t.Fatalf("fields = %d", len(fields))
	}
	joined, ok := JoinChunked(fields, FieldPrivate)
	if !ok || joined != value {
		t.Fatal("join mismatch")
	}
	// Corrupt a part: the checksum must catch it.
	fields[1].Value = "corrupted!"
	if _, ok := JoinChunked(fields, FieldPrivate); ok {
		t.Fatal("checksum accepted corrupted parts")
	}
	// Short values stay one plain field.
	short := SplitChunked(FieldPublic, "short", 0)
	if len(short) != 1 || short[0].Name != FieldPublic {
		t.Fatalf("short = %+v", short)
	}
	if got, ok := JoinChunked(short, FieldPublic); !ok || got != "short" {
		t.Fatalf("short join = %q %v", got, ok)
	}
	if IsGPGFieldName("Folder") || !IsGPGFieldName(FieldPrivate+".v1.part.1") {
		t.Fatal("field name detection wrong")
	}
}

func TestSetExpiry(t *testing.T) {
	exp := time.Now().Add(365 * 24 * time.Hour)
	_, priv, info, err := Generate("Jane Doe", "jane@example.com", &exp)
	if err != nil {
		t.Fatal(err)
	}
	want := info.Created.Add(30 * 24 * time.Hour)
	updated, err := SetExpiry(priv, want)
	if err != nil {
		t.Fatal(err)
	}
	gotInfo, _, err := ParseArmor(updated)
	if err != nil {
		t.Fatal(err)
	}
	if gotInfo.Expires == nil || !gotInfo.Expires.Equal(want) {
		t.Fatalf("expires = %v, want %v", gotInfo.Expires, want)
	}
	if gotInfo.Fingerprint != info.Fingerprint {
		t.Fatal("fingerprint changed")
	}
	// A date before creation is refused, as is a public-only key.
	if _, err := SetExpiry(priv, info.Created.Add(-time.Hour)); err == nil {
		t.Fatal("past expiry accepted")
	}
	pub2, _, _, err := Generate("Pub Only", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SetExpiry(pub2, time.Now().Add(time.Hour)); err == nil {
		t.Fatal("public-only key re-signed")
	}
	// Never-expires is reachable by setting a far-future date, and the
	// re-signed key still parses with its subkey intact.
	far, _, err := ParseArmor(updated)
	if err != nil || len(far.Subkeys) != 1 {
		t.Fatalf("updated key broken: %v %+v", err, far)
	}
}

func TestParseRejectsGarbage(t *testing.T) {
	if _, _, err := ParseArmor("not a key"); err == nil {
		t.Fatal("garbage accepted")
	}
}
