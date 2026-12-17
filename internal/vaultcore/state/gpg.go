package state

import (
	"time"

	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/pgp"
)

// IsGPGItem reports whether c is a GPG key item: a secure note carrying
// key material in the govault.gpg.* custom fields.
func IsGPGItem(c *Cipher) bool {
	if c == nil || c.Type != api.CipherTypeSecureNote {
		return false
	}
	for _, f := range c.Fields {
		if pgp.IsGPGFieldName(f.Name) {
			return true
		}
	}
	return false
}

func gpgFields(c *Cipher) []pgp.Field {
	fields := make([]pgp.Field, 0, len(c.Fields))
	for _, f := range c.Fields {
		fields = append(fields, pgp.Field{Name: f.Name, Value: f.Value, Type: f.Type})
	}
	return fields
}

// StoredGPGKeys returns the armored public key, private key and stored
// fingerprint of a GPG item, reassembled from any chunks.
func StoredGPGKeys(c *Cipher) (publicArmor, privateArmor, fingerprint string) {
	if c == nil {
		return "", "", ""
	}
	fields := gpgFields(c)
	publicArmor, _ = pgp.JoinChunked(fields, pgp.FieldPublic)
	privateArmor, _ = pgp.JoinChunked(fields, pgp.FieldPrivate)
	for _, f := range c.Fields {
		if f.Name == pgp.FieldFingerprint {
			fingerprint = f.Value
		}
	}
	return publicArmor, privateArmor, fingerprint
}

// GPGInfo parses a GPG item's key (public first, then private) into
// display information.
func GPGInfo(c *Cipher) (*pgp.KeyInfo, bool) {
	pub, priv, _ := StoredGPGKeys(c)
	for _, armor := range []string{pub, priv} {
		if armor == "" {
			continue
		}
		if info, _, err := pgp.ParseArmor(armor); err == nil {
			return info, true
		}
	}
	return nil, false
}

// GPGExpired reports whether a GPG item's key is expired or revoked at
// now: the primary key past its expiry, or every subkey of a capability
// (signing or encryption) expired or revoked.
func GPGExpired(c *Cipher, now time.Time) bool {
	info, ok := GPGInfo(c)
	if !ok {
		return false
	}
	if info.Revoked {
		return true
	}
	if info.Expires != nil && !now.Before(*info.Expires) {
		return true
	}
	sign, encrypt := info.CapabilityExpired(now)
	return sign || encrypt
}
