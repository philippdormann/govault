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

// StoredGPGPassphrase returns the passphrase stored on the GPG key item
// itself, or "".
func StoredGPGPassphrase(c *Cipher) string {
	if c == nil {
		return ""
	}
	for _, f := range c.Fields {
		if f.Name == pgp.FieldPassphrase {
			return f.Value
		}
	}
	return ""
}

// ResolveGPGPrivateKey returns the item's private key armor unlocked:
// unchanged when unprotected, or decrypted with a candidate passphrase
// (the passphrase stored on the item, then linked logins' passwords in
// link order, mirroring SSH keys). byID must hold clones whose hidden
// passwords are blanked, so a hidden login's password can never be used
// here. The second result is false when no candidate unlocks the key.
func ResolveGPGPrivateKey(c *Cipher, byID map[string]*Cipher) (string, bool) {
	_, priv, _ := StoredGPGKeys(c)
	if priv == "" {
		return "", false
	}
	var candidates []string
	if pass := StoredGPGPassphrase(c); pass != "" {
		candidates = append(candidates, pass)
	}
	for _, id := range LinkedIDs(c) {
		linked := byID[id]
		if linked == nil || linked.Login == nil || linked.HidePassword || linked.Login.Password == "" {
			continue
		}
		candidates = append(candidates, linked.Login.Password)
	}
	unlocked, err := pgp.UnlockArmor(priv, candidates)
	if err != nil {
		return "", false
	}
	return unlocked, true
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
