// Package pgp reads, inspects and generates OpenPGP keys for vault items.
//
// A GPG key item is a Bitwarden secure note whose key material lives in
// custom fields (the conventions GoVault uses, so items stay readable in
// other clients as ordinary fields):
//
//	govault.gpg.public_key.armored    the public key, armored
//	govault.gpg.private_key.armored   the private key, armored, hidden
//	govault.gpg.fingerprint           the primary fingerprint, hex
//	govault.gpg.passphrase            the private key's own passphrase, hidden
//
// A value longer than ChunkLimit bytes is split into numbered part fields
// (…​.v1.part.1, …​.v1.part.2, …) plus a …​.v1.sha256 checksum field.
package pgp

import (
	"bytes"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// Field names of the storage convention.
const (
	FieldPublic      = "govault.gpg.public_key.armored"
	FieldPrivate     = "govault.gpg.private_key.armored"
	FieldFingerprint = "govault.gpg.fingerprint"
	FieldPassphrase  = "govault.gpg.passphrase"
	prefix           = "govault.gpg."
	chunkLimit       = 3000
)

// Field is one custom field as the vault stores it.
type Field struct {
	Name  string
	Value string
	Type  int
}

// IsGPGFieldName reports whether a custom field belongs to key storage.
func IsGPGFieldName(name string) bool {
	return strings.HasPrefix(strings.ToLower(name), prefix)
}

// JoinChunked reassembles a stored value: the plain field when present,
// else its numbered parts in order. When a sha256 checksum field is
// present it must match. The second result is false when no field for the
// value exists or the checksum does not match.
func JoinChunked(fields []Field, base string) (string, bool) {
	byName := map[string]string{}
	for _, f := range fields {
		byName[f.Name] = f.Value
	}
	if v, ok := byName[base]; ok {
		return v, true
	}
	var parts []string
	for n := 1; ; n++ {
		v, ok := byName[base+".v1.part."+strconv.Itoa(n)]
		if !ok {
			break
		}
		parts = append(parts, v)
	}
	if len(parts) == 0 {
		return "", false
	}
	joined := strings.Join(parts, "")
	if sum, ok := byName[base+".v1.sha256"]; ok {
		h := sha256.Sum256([]byte(joined))
		if !strings.EqualFold(hex.EncodeToString(h[:]), strings.TrimSpace(sum)) {
			return "", false
		}
	}
	return joined, true
}

// SplitChunked turns a value into its storage fields: one plain field, or
// numbered parts plus a checksum when it exceeds the chunk limit.
func SplitChunked(base, value string, typ int) []Field {
	if len(value) <= chunkLimit {
		return []Field{{Name: base, Value: value, Type: typ}}
	}
	var fields []Field
	for i, start := 0, 0; start < len(value); i, start = i+1, start+chunkLimit {
		end := min(start+chunkLimit, len(value))
		fields = append(fields, Field{
			Name:  fmt.Sprintf("%s.v1.part.%d", base, i+1),
			Value: value[start:end],
			Type:  typ,
		})
	}
	h := sha256.Sum256([]byte(value))
	fields = append(fields, Field{Name: base + ".v1.sha256", Value: hex.EncodeToString(h[:]), Type: 0})
	return fields
}

// SubkeyInfo describes one subkey of a certificate.
type SubkeyInfo struct {
	Fingerprint string
	KeyID       string
	Algorithm   string
	Bits        int
	Created     time.Time
	Expires     *time.Time
	CanSign     bool
	CanEncrypt  bool
	Revoked     bool
}

// KeyInfo is everything the vault shows about a key, derived by parsing
// the key packets, never from stored display fields.
type KeyInfo struct {
	Fingerprint      string
	KeyID            string
	Algorithm        string
	Bits             int
	Created          time.Time
	Expires          *time.Time
	UserIDs          []string
	Emails           []string
	Subkeys          []SubkeyInfo
	Revoked          bool
	HasPrivate       bool
	PrivateEncrypted bool
	Weak             bool
}

// CapabilityExpired reports whether every signing subkey, or every
// encryption subkey, is expired or revoked at now. A capability with no
// subkeys is never reported expired here: signing falls back to the
// primary key, and a key without encryption subkeys simply cannot
// encrypt.
func (info *KeyInfo) CapabilityExpired(now time.Time) (sign, encrypt bool) {
	var signSubs, encSubs []SubkeyInfo
	for _, s := range info.Subkeys {
		if s.CanSign {
			signSubs = append(signSubs, s)
		}
		if s.CanEncrypt {
			encSubs = append(encSubs, s)
		}
	}
	expired := func(subs []SubkeyInfo) bool {
		if len(subs) == 0 {
			return false
		}
		for _, s := range subs {
			if !s.Revoked && (s.Expires == nil || now.Before(*s.Expires)) {
				return false
			}
		}
		return true
	}
	return expired(signSubs), expired(encSubs)
}

// SubkeyExpiringSoon reports whether the last usable subkey of some
// capability expires within window from now (but is not yet expired).
func (info *KeyInfo) SubkeyExpiringSoon(now time.Time, window time.Duration) bool {
	for _, kind := range []func(SubkeyInfo) bool{
		func(s SubkeyInfo) bool { return s.CanSign },
		func(s SubkeyInfo) bool { return s.CanEncrypt },
	} {
		var last *time.Time
		usable := false
		for _, s := range info.Subkeys {
			if !kind(s) || s.Revoked || (s.Expires != nil && !now.Before(*s.Expires)) {
				continue
			}
			usable = true
			if s.Expires == nil {
				last = nil
				break
			}
			if last == nil || s.Expires.After(*last) {
				t := *s.Expires
				last = &t
			}
		}
		if usable && last != nil && last.Sub(now) <= window {
			return true
		}
	}
	return false
}

var emailRe = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)

// ParseArmor parses one armored public or private key block.
func ParseArmor(armored string) (*KeyInfo, *openpgp.Entity, error) {
	entities, err := readEntities(armored)
	if err != nil {
		return nil, nil, err
	}
	if len(entities) != 1 {
		return nil, nil, fmt.Errorf("pgp: expected one key, found %d", len(entities))
	}
	return InfoFromEntity(entities[0]), entities[0], nil
}

func readEntities(armored string) ([]*openpgp.Entity, error) {
	// ReadArmoredKeyRing handles PUBLIC KEY BLOCK armor; private blocks
	// go through armor.Decode and the packet reader.
	if entities, err := openpgp.ReadArmoredKeyRing(strings.NewReader(armored)); err == nil {
		return entities, nil
	}
	bodyType, body, err := armorDecode([]byte(armored))
	if err != nil {
		return nil, err
	}
	_ = bodyType
	return openpgp.ReadKeyRing(bytes.NewReader(body))
}

func armorDecode(data []byte) (string, []byte, error) {
	r, err := armor.Decode(bytes.NewReader(data))
	if err != nil {
		return "", nil, err
	}
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(r.Body); err != nil {
		return "", nil, err
	}
	return r.Type, buf.Bytes(), nil
}

// InfoFromEntity derives display information from a parsed entity.
func InfoFromEntity(e *openpgp.Entity) *KeyInfo {
	info := &KeyInfo{
		Fingerprint: fingerprintHex(e.PrimaryKey),
		KeyID:       keyIDHex(e.PrimaryKey),
		Algorithm:   algorithmName(e.PrimaryKey.PubKeyAlgo),
		Bits:        keyBits(e.PrimaryKey.PublicKey),
		Created:     e.PrimaryKey.CreationTime,
		Revoked:     len(e.Revocations) > 0,
		HasPrivate:  e.PrivateKey != nil && !e.PrivateKey.Dummy(),
	}
	if e.PrivateKey != nil {
		info.PrivateEncrypted = e.PrivateKey.Encrypted
	}
	if sig := primarySignature(e); sig != nil && sig.KeyLifetimeSecs != nil && *sig.KeyLifetimeSecs > 0 && !e.PrimaryKey.CreationTime.IsZero() {
		t := e.PrimaryKey.CreationTime.Add(time.Duration(*sig.KeyLifetimeSecs) * time.Second)
		info.Expires = &t
	}
	seenEmail := map[string]bool{}
	for id := range e.Identities {
		info.UserIDs = append(info.UserIDs, id)
		for _, em := range emailRe.FindAllString(id, -1) {
			if !seenEmail[em] {
				seenEmail[em] = true
				info.Emails = append(info.Emails, em)
			}
		}
	}
	sort.Strings(info.UserIDs)
	for _, sub := range e.Subkeys {
		si := SubkeyInfo{
			Fingerprint: fingerprintHex(sub.PublicKey),
			KeyID:       keyIDHex(sub.PublicKey),
			Algorithm:   algorithmName(sub.PublicKey.PubKeyAlgo),
			Bits:        keyBits(sub.PublicKey.PublicKey),
			Created:     sub.PublicKey.CreationTime,
			Revoked:     sub.Sig != nil && sub.Sig.RevocationReason != nil,
		}
		if sub.Sig != nil {
			si.CanSign = sub.Sig.FlagSign || sub.Sig.FlagAuthenticate
			si.CanEncrypt = sub.Sig.FlagEncryptCommunications || sub.Sig.FlagEncryptStorage
			if sub.Sig.KeyLifetimeSecs != nil && *sub.Sig.KeyLifetimeSecs > 0 && !sub.PublicKey.CreationTime.IsZero() {
				t := sub.PublicKey.CreationTime.Add(time.Duration(*sub.Sig.KeyLifetimeSecs) * time.Second)
				si.Expires = &t
			}
		}
		info.Subkeys = append(info.Subkeys, si)
	}
	info.Weak = isWeak(info.Algorithm, info.Bits)
	for _, si := range info.Subkeys {
		if isWeak(si.Algorithm, si.Bits) {
			info.Weak = true
		}
	}
	return info
}

func primarySignature(e *openpgp.Entity) *packet.Signature {
	if e.SelfSignature != nil {
		return e.SelfSignature
	}
	for _, ident := range e.Identities {
		if ident.SelfSignature != nil {
			return ident.SelfSignature
		}
	}
	if len(e.Signatures) > 0 {
		return e.Signatures[0]
	}
	return nil
}

func isWeak(algorithm string, bits int) bool {
	switch algorithm {
	case "DSA", "ElGamal":
		return true
	case "RSA":
		return bits > 0 && bits < 2048
	}
	return false
}

func fingerprintHex(pk *packet.PublicKey) string {
	if pk == nil {
		return ""
	}
	return strings.ToUpper(hex.EncodeToString(pk.Fingerprint))
}

func keyIDHex(pk *packet.PublicKey) string {
	if pk == nil {
		return ""
	}
	return fmt.Sprintf("%016X", pk.KeyId)
}

func algorithmName(algo packet.PublicKeyAlgorithm) string {
	switch algo {
	case packet.PubKeyAlgoRSA:
		return "RSA"
	case packet.PubKeyAlgoDSA:
		return "DSA"
	case packet.PubKeyAlgoElGamal:
		return "ElGamal"
	case packet.PubKeyAlgoECDSA:
		return "ECDSA"
	case packet.PubKeyAlgoECDH:
		return "ECDH"
	case packet.PubKeyAlgoEd25519:
		return "Ed25519"
	case packet.PubKeyAlgoX25519:
		return "X25519"
	case packet.PubKeyAlgoEd448:
		return "Ed448"
	case packet.PubKeyAlgoX448:
		return "X448"
	}
	return fmt.Sprintf("Algorithm %d", int(algo))
}

func keyBits(pub any) int {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return k.N.BitLen()
	case *dsa.PublicKey:
		if k.P != nil {
			return k.P.BitLen()
		}
	case *ecdsa.PublicKey:
		if k.Curve != nil {
			return k.Curve.Params().BitSize
		}
	case ed25519.PublicKey:
		return 256
	}
	return 0
}

// PublicArmor renders an entity's public key, armored.
func PublicArmor(e *openpgp.Entity) (string, error) {
	var buf bytes.Buffer
	w, err := armor.Encode(&buf, openpgp.PublicKeyType, nil)
	if err != nil {
		return "", err
	}
	if err := e.Serialize(w); err != nil {
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// PrivateArmor renders an entity's private key, armored, without a
// passphrase.
func PrivateArmor(e *openpgp.Entity) (string, error) {
	var buf bytes.Buffer
	w, err := armor.Encode(&buf, openpgp.PrivateKeyType, nil)
	if err != nil {
		return "", err
	}
	if err := e.SerializePrivate(w, nil); err != nil {
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// SetExpiry re-signs a private key's self-signatures with a new expiry
// date and returns the re-armored private key. The date must be after the
// key's creation. Subkey expiries are unchanged.
func SetExpiry(privateArmor string, expiresAt time.Time) (string, error) {
	_, entity, err := ParseArmor(privateArmor)
	if err != nil {
		return "", err
	}
	if entity.PrivateKey == nil || entity.PrivateKey.Dummy() {
		return "", errors.New("pgp: this key has no private key to sign with")
	}
	if entity.PrivateKey.Encrypted {
		return "", errors.New("pgp: the private key is passphrase-protected")
	}
	lifetime := expiresAt.Sub(entity.PrimaryKey.CreationTime)
	if lifetime <= 0 {
		return "", errors.New("pgp: expiry date must be after the key was created")
	}
	secs := uint32(lifetime / time.Second)
	set := func(sig *packet.Signature) {
		if sig != nil {
			s := secs
			sig.KeyLifetimeSecs = &s
		}
	}
	set(entity.SelfSignature)
	seen := map[*packet.Signature]bool{}
	for _, ident := range entity.Identities {
		set(ident.SelfSignature)
		if ident.SelfSignature != nil {
			seen[ident.SelfSignature] = true
		}
	}
	for _, sig := range entity.Signatures {
		if !seen[sig] {
			set(sig)
		}
	}
	return PrivateArmor(entity)
}

// Generate creates an Ed25519 certification key with an X25519 encryption
// subkey for name <email>, expiring at expiresAt (nil means never).
func Generate(name, email string, expiresAt *time.Time) (publicArmor, privateArmor string, info *KeyInfo, err error) {
	cfg := &packet.Config{Algorithm: packet.PubKeyAlgoEd25519}
	if expiresAt != nil {
		lifetime := time.Until(*expiresAt)
		if lifetime <= 0 {
			return "", "", nil, errors.New("pgp: expiry date is not in the future")
		}
		cfg.KeyLifetimeSecs = uint32(lifetime / time.Second)
	}
	entity, err := openpgp.NewEntity(name, "", email, cfg)
	if err != nil {
		return "", "", nil, err
	}
	publicArmor, err = PublicArmor(entity)
	if err != nil {
		return "", "", nil, err
	}
	privateArmor, err = PrivateArmor(entity)
	if err != nil {
		return "", "", nil, err
	}
	return publicArmor, privateArmor, InfoFromEntity(entity), nil
}
