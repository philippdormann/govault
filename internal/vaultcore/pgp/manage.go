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

// GenerateWithOptions creates a new key per opts: a certification/signing
// primary key with an encryption subkey, expiring at ExpiresAt (nil
// means never), the private key encrypted with Passphrase when set.
func GenerateWithOptions(opts GenerateOptions) (publicArmor, privateArmor string, info *KeyInfo, err error) {
	cfg := &packet.Config{}
	switch strings.ToLower(strings.TrimSpace(opts.Algorithm)) {
	case "", "ed25519":
		cfg.Algorithm = packet.PubKeyAlgoEd25519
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
		return "", "", nil, fmt.Errorf("pgp: unknown algorithm %q", opts.Algorithm)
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
