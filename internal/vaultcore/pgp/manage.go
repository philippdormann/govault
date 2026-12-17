package pgp

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// GenerateOptions controls GenerateWithOptions. Algorithm is "ed25519"
// (default), "rsa2048", "rsa3072", "rsa4096", "ecdsa256", "ecdsa384" or
// "ecdsa521". Passphrase, when set, encrypts the private key.
type GenerateOptions struct {
	Name       string
	Email      string
	Comment    string
	ExpiresAt  *time.Time
	Passphrase string
	Algorithm  string
}

// algorithmConfig maps an algorithm name ("ed25519", "rsa2048", …) to a
// packet.Config for key generation. Empty means Ed25519.
func algorithmConfig(algorithm string) (*packet.Config, error) {
	cfg := &packet.Config{}
	switch strings.ToLower(strings.TrimSpace(algorithm)) {
	case "", "ed25519":
		// Legacy EdDSA (algorithm 22) in a v4 key: the form GnuPG
		// generates and accepts. The native Ed25519 algorithm (27)
		// is v6-only and GnuPG rejects it in v4 keys.
		cfg.Algorithm = packet.PubKeyAlgoEdDSA
	case "rsa2048":
		cfg.Algorithm = packet.PubKeyAlgoRSA
		cfg.RSABits = 2048
	case "rsa3072":
		cfg.Algorithm = packet.PubKeyAlgoRSA
		cfg.RSABits = 3072
	case "rsa4096":
		cfg.Algorithm = packet.PubKeyAlgoRSA
		cfg.RSABits = 4096
	case "ecdsa256":
		cfg.Algorithm = packet.PubKeyAlgoECDSA
		cfg.Curve = packet.CurveNistP256
	case "ecdsa384":
		cfg.Algorithm = packet.PubKeyAlgoECDSA
		cfg.Curve = packet.CurveNistP384
	case "ecdsa521":
		cfg.Algorithm = packet.PubKeyAlgoECDSA
		cfg.Curve = packet.CurveNistP521
	default:
		return nil, fmt.Errorf("pgp: unknown algorithm %q", algorithm)
	}
	return cfg, nil
}

// GenerateWithOptions creates a new key per opts: a certification/signing
// primary key with an encryption subkey, expiring at ExpiresAt (nil
// means never), the private key encrypted with Passphrase when set.
func GenerateWithOptions(opts GenerateOptions) (publicArmor, privateArmor string, info *KeyInfo, err error) {
	cfg, err := algorithmConfig(opts.Algorithm)
	if err != nil {
		return "", "", nil, err
	}
	if opts.ExpiresAt != nil {
		lifetime := time.Until(*opts.ExpiresAt)
		if lifetime <= 0 {
			return "", "", nil, errors.New("pgp: expiry date is not in the future")
		}
		cfg.KeyLifetimeSecs = uint32(lifetime / time.Second)
	}
	entity, err := openpgp.NewEntity(opts.Name, opts.Comment, opts.Email, cfg)
	if err != nil {
		return "", "", nil, err
	}
	publicArmor, privateArmor, err = renderKeyPair(entity, opts.Passphrase)
	if err != nil {
		return "", "", nil, err
	}
	return publicArmor, privateArmor, InfoFromEntity(entity), nil
}

// renderKeyPair armors an entity's public and private keys, encrypting
// the private key with encryptWith when it is not empty. The entity must
// hold decrypted private keys; signing happens before encryption.
func renderKeyPair(entity *openpgp.Entity, encryptWith string) (string, string, error) {
	pub, err := PublicArmor(entity)
	if err != nil {
		return "", "", err
	}
	priv, err := PrivateArmor(entity)
	if err != nil {
		return "", "", err
	}
	if encryptWith == "" {
		return pub, priv, nil
	}
	_, encEntity, err := ParseArmor(priv)
	if err != nil {
		return "", "", err
	}
	if err := encEntity.EncryptPrivateKeys([]byte(encryptWith), nil); err != nil {
		return "", "", err
	}
	var buf bytes.Buffer
	w, err := armor.Encode(&buf, openpgp.PrivateKeyType, nil)
	if err != nil {
		return "", "", err
	}
	if err := encEntity.SerializePrivateWithoutSigning(w, nil); err != nil {
		return "", "", err
	}
	if err := w.Close(); err != nil {
		return "", "", err
	}
	return pub, buf.String(), nil
}

func entityEncrypted(entity *openpgp.Entity) bool {
	if entity.PrivateKey != nil && entity.PrivateKey.Encrypted {
		return true
	}
	for _, sub := range entity.Subkeys {
		if sub.PrivateKey != nil && sub.PrivateKey.Encrypted {
			return true
		}
	}
	return false
}

// UnlockEntity parses armored private key material and decrypts it with
// passphrase when it is passphrase-protected.
func UnlockEntity(privateArmor, passphrase string) (*openpgp.Entity, error) {
	_, entity, err := ParseArmor(privateArmor)
	if err != nil {
		return nil, err
	}
	if entity.PrivateKey == nil || entity.PrivateKey.Dummy() {
		return nil, errors.New("pgp: this key has no private key")
	}
	if entityEncrypted(entity) {
		if passphrase == "" {
			return nil, errors.New("pgp: the private key is passphrase-protected")
		}
		if err := entity.DecryptPrivateKeys([]byte(passphrase)); err != nil {
			return nil, errors.New("pgp: wrong passphrase for the private key")
		}
	}
	return entity, nil
}

// ResolveEntity unlocks private key material with the first candidate
// passphrase that works. An unprotected key needs no candidate.
func ResolveEntity(privateArmor string, candidates []string) (*openpgp.Entity, error) {
	_, entity, err := ParseArmor(privateArmor)
	if err != nil {
		return nil, err
	}
	if entity.PrivateKey == nil || entity.PrivateKey.Dummy() {
		return nil, errors.New("pgp: this key has no private key")
	}
	if !entityEncrypted(entity) {
		return entity, nil
	}
	for _, pass := range candidates {
		if pass == "" {
			continue
		}
		_, freshEntity, err := ParseArmor(privateArmor)
		if err != nil {
			return nil, err
		}
		if err := freshEntity.DecryptPrivateKeys([]byte(pass)); err == nil {
			return freshEntity, nil
		}
	}
	return nil, errors.New("pgp: no candidate passphrase unlocks the private key")
}

// UnlockArmor returns the private key re-armored without passphrase
// protection, unlocked with the first candidate that works (none needed
// for an unprotected key).
func UnlockArmor(privateArmor string, candidates []string) (string, error) {
	entity, err := ResolveEntity(privateArmor, candidates)
	if err != nil {
		return "", err
	}
	return PrivateArmor(entity)
}

// loadForModify parses and unlocks a private key for editing. It reports
// whether the stored key was passphrase-protected.
func loadForModify(privateArmor, passphrase string) (*openpgp.Entity, bool, error) {
	entity, err := UnlockEntity(privateArmor, passphrase)
	if err != nil {
		return nil, false, err
	}
	// UnlockEntity decrypted in place; reparse to learn the stored state.
	_, stored, err := ParseArmor(privateArmor)
	if err != nil {
		return nil, false, err
	}
	return entity, entityEncrypted(stored), nil
}

// finishModify renders an edited entity. A previously protected key is
// re-encrypted with newPassphrase, or with passphrase when newPassphrase
// is empty.
func finishModify(entity *openpgp.Entity, wasEncrypted bool, passphrase, newPassphrase string) (string, string, error) {
	encryptWith := newPassphrase
	if encryptWith == "" && wasEncrypted {
		encryptWith = passphrase
	}
	return renderKeyPair(entity, encryptWith)
}

// SetPassphrase changes a private key's passphrase: it unlocks with
// oldPassphrase and re-encrypts with newPassphrase (empty removes
// protection).
func SetPassphrase(privateArmor, oldPassphrase, newPassphrase string) (string, string, error) {
	entity, _, err := loadForModify(privateArmor, oldPassphrase)
	if err != nil {
		return "", "", err
	}
	return renderKeyPair(entity, newPassphrase)
}

// SetExpiryWithPassphrase re-signs a private key's primary
// self-signatures with a new expiry (nil means never expires; subkey
// expiries are unchanged) and returns the new public and private armor.
// The key is unlocked with passphrase and re-encrypted with it when it
// was protected.
func SetExpiryWithPassphrase(privateArmor, passphrase string, expiresAt *time.Time) (string, string, error) {
	entity, wasEncrypted, err := loadForModify(privateArmor, passphrase)
	if err != nil {
		return "", "", err
	}
	var lifetime *uint32
	if expiresAt != nil {
		d := expiresAt.Sub(entity.PrimaryKey.CreationTime)
		if d <= 0 {
			return "", "", errors.New("pgp: expiry date must be after the key was created")
		}
		secs := uint32(d / time.Second)
		lifetime = &secs
	}
	set := func(sig *packet.Signature) {
		if sig != nil {
			sig.KeyLifetimeSecs = lifetime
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
	return finishModify(entity, wasEncrypted, passphrase, "")
}

// SetSubkeyExpiry re-signs one subkey's binding signature with a new
// expiry (nil means never) and returns the new public and private armor.
func SetSubkeyExpiry(privateArmor, passphrase string, index int, expiresAt *time.Time) (string, string, error) {
	entity, wasEncrypted, err := loadForModify(privateArmor, passphrase)
	if err != nil {
		return "", "", err
	}
	if index < 0 || index >= len(entity.Subkeys) {
		return "", "", errors.New("pgp: no such subkey")
	}
	sub := entity.Subkeys[index]
	if sub.Sig == nil {
		return "", "", errors.New("pgp: subkey has no binding signature to re-sign")
	}
	if expiresAt != nil {
		if !expiresAt.After(sub.PublicKey.CreationTime) {
			return "", "", errors.New("pgp: expiry date must be after the subkey was created")
		}
		secs := uint32(expiresAt.Sub(sub.PublicKey.CreationTime) / time.Second)
		sub.Sig.KeyLifetimeSecs = &secs
	} else {
		sub.Sig.KeyLifetimeSecs = nil
	}
	return finishModify(entity, wasEncrypted, passphrase, "")
}

// subkeyConfig derives a generation config for a new subkey of entity:
// the primary key's algorithm family and size, unless algorithm (see
// GenerateOptions) overrides it.
func subkeyConfig(entity *openpgp.Entity, algorithm string, expiresAt *time.Time) (*packet.Config, error) {
	var cfg *packet.Config
	var err error
	if strings.TrimSpace(algorithm) != "" {
		cfg, err = algorithmConfig(algorithm)
		if err != nil {
			return nil, err
		}
	} else {
		cfg = &packet.Config{Algorithm: entity.PrimaryKey.PubKeyAlgo}
		switch entity.PrimaryKey.PubKeyAlgo {
		case packet.PubKeyAlgoRSA:
			cfg.RSABits = keyBits(entity.PrimaryKey.PublicKey)
		case packet.PubKeyAlgoECDSA:
			// Match the primary's curve.
			switch curveBitsFromPub(entity.PrimaryKey.PublicKey) {
			case 256:
				cfg.Curve = packet.CurveNistP256
			case 384:
				cfg.Curve = packet.CurveNistP384
			case 521:
				cfg.Curve = packet.CurveNistP521
			}
		}
	}
	if expiresAt != nil {
		lifetime := time.Until(*expiresAt)
		if lifetime <= 0 {
			return nil, errors.New("pgp: expiry date is not in the future")
		}
		cfg.KeyLifetimeSecs = uint32(lifetime / time.Second)
	}
	return cfg, nil
}

func curveBitsFromPub(pub any) int {
	return keyBits(pub)
}

// AddSubkey adds a subkey of kind "sign", "encrypt" or "auth" to a
// private key and returns the new public and private armor. algorithm
// follows GenerateOptions; empty matches the primary key.
func AddSubkey(privateArmor, passphrase, kind string, expiresAt *time.Time, algorithm string) (string, string, error) {
	entity, wasEncrypted, err := loadForModify(privateArmor, passphrase)
	if err != nil {
		return "", "", err
	}
	cfg, err := subkeyConfig(entity, algorithm, expiresAt)
	if err != nil {
		return "", "", err
	}
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "sign":
		err = entity.AddSigningSubkey(cfg)
	case "encrypt":
		err = entity.AddEncryptionSubkey(cfg)
	case "auth":
		err = entity.AddSigningSubkey(cfg)
		if err == nil {
			sub := entity.Subkeys[len(entity.Subkeys)-1]
			sub.Sig.FlagSign = false
			sub.Sig.FlagAuthenticate = true
		}
	default:
		err = fmt.Errorf("pgp: unknown subkey kind %q", kind)
	}
	if err != nil {
		return "", "", err
	}
	return finishModify(entity, wasEncrypted, passphrase, "")
}

// AddUserID adds a user ID (name <email>) to a private key, self-signed
// with the primary key, and returns the new public and private armor.
func AddUserID(privateArmor, passphrase, name, email string) (string, string, error) {
	entity, wasEncrypted, err := loadForModify(privateArmor, passphrase)
	if err != nil {
		return "", "", err
	}
	if err := entity.AddUserId(strings.TrimSpace(name), "", strings.TrimSpace(email), &packet.Config{}); err != nil {
		return "", "", err
	}
	return finishModify(entity, wasEncrypted, passphrase, "")
}

// revokeKeySignature creates and attaches a primary-key revocation
// signature via the library helper (which signs with the correct
// revocation hash) and returns it for the certificate.
func revokeKeySignature(entity *openpgp.Entity, reasonCode byte, reasonText string) (*packet.Signature, error) {
	reason := packet.ReasonForRevocation(reasonCode)
	if err := entity.RevokeKey(reason, reasonText, nil); err != nil {
		return nil, err
	}
	return entity.Revocations[len(entity.Revocations)-1], nil
}

// revokeSubkeySignature creates and attaches a subkey revocation
// signature via the library helper and returns it.
func revokeSubkeySignature(entity *openpgp.Entity, index int, reasonCode byte, reasonText string) (*packet.Signature, error) {
	reason := packet.ReasonForRevocation(reasonCode)
	sub := &entity.Subkeys[index]
	if err := entity.RevokeSubkey(sub, reason, reasonText, nil); err != nil {
		return nil, err
	}
	return sub.Revocations[len(sub.Revocations)-1], nil
}

func signatureArmor(sig *packet.Signature) (string, error) {
	var buf bytes.Buffer
	w, err := armor.Encode(&buf, openpgp.SignatureType, nil)
	if err != nil {
		return "", err
	}
	if err := sig.Serialize(w); err != nil {
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// RevokeKey revokes the primary key itself (reasonCode follows RFC 4880:
// 0 no reason, 1 superseded, 2 compromised, 3 retired) and returns the
// new public and private armor plus the armored revocation certificate
// to publish alongside the public key.
func RevokeKey(privateArmor, passphrase string, reasonCode byte, reasonText string) (string, string, string, error) {
	entity, wasEncrypted, err := loadForModify(privateArmor, passphrase)
	if err != nil {
		return "", "", "", err
	}
	if len(entity.Revocations) > 0 {
		return "", "", "", errors.New("pgp: this key is already revoked")
	}
	sig, err := revokeKeySignature(entity, reasonCode, reasonText)
	if err != nil {
		return "", "", "", err
	}
	pub, priv, err := finishModify(entity, wasEncrypted, passphrase, "")
	if err != nil {
		return "", "", "", err
	}
	cert, err := signatureArmor(sig)
	return pub, priv, cert, err
}

// RevokeSubkey revokes one subkey and returns the new public and private
// armor plus the armored revocation certificate.
func RevokeSubkey(privateArmor, passphrase string, index int, reasonCode byte, reasonText string) (string, string, string, error) {
	entity, wasEncrypted, err := loadForModify(privateArmor, passphrase)
	if err != nil {
		return "", "", "", err
	}
	if index < 0 || index >= len(entity.Subkeys) {
		return "", "", "", errors.New("pgp: no such subkey")
	}
	sig, err := revokeSubkeySignature(entity, index, reasonCode, reasonText)
	if err != nil {
		return "", "", "", err
	}
	pub, priv, err := finishModify(entity, wasEncrypted, passphrase, "")
	if err != nil {
		return "", "", "", err
	}
	cert, err := signatureArmor(sig)
	return pub, priv, cert, err
}

// RotateSubkey revokes one subkey and adds a fresh subkey of the same
// kind (sign, encrypt or auth) in its place.
func RotateSubkey(privateArmor, passphrase string, index int, expiresAt *time.Time, algorithm string) (string, string, error) {
	entity, wasEncrypted, err := loadForModify(privateArmor, passphrase)
	if err != nil {
		return "", "", err
	}
	if index < 0 || index >= len(entity.Subkeys) {
		return "", "", errors.New("pgp: no such subkey")
	}
	sub := entity.Subkeys[index]
	kind := "sign"
	if sub.Sig != nil && (sub.Sig.FlagEncryptCommunications || sub.Sig.FlagEncryptStorage) {
		kind = "encrypt"
	} else if sub.Sig != nil && sub.Sig.FlagAuthenticate {
		kind = "auth"
	}
	if _, err := revokeSubkeySignature(entity, index, byte(packet.KeySuperseded), ""); err != nil {
		return "", "", err
	}
	cfg, err := subkeyConfig(entity, algorithm, expiresAt)
	if err != nil {
		return "", "", err
	}
	switch kind {
	case "encrypt":
		err = entity.AddEncryptionSubkey(cfg)
	case "auth":
		err = entity.AddSigningSubkey(cfg)
		if err == nil {
			added := entity.Subkeys[len(entity.Subkeys)-1]
			added.Sig.FlagSign = false
			added.Sig.FlagAuthenticate = true
		}
	default:
		err = entity.AddSigningSubkey(cfg)
	}
	if err != nil {
		return "", "", err
	}
	return finishModify(entity, wasEncrypted, passphrase, "")
}
