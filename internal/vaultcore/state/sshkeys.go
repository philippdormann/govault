package state

import (
	"strconv"
	"strings"

	"github.com/txchen/govault/internal/vaultcore/gen"
)

// SSHKeyPassphraseField is the hidden custom field that may hold an SSH
// key's own passphrase on the key item itself.
const SSHKeyPassphraseField = "govault.ssh.passphrase"

const linkFieldPrefix = "govault.link."

// IsLinkFieldName reports whether a custom field stores an item link
// (govault.link.1, govault.link.2, …).
func IsLinkFieldName(name string) bool {
	return strings.HasPrefix(strings.ToLower(name), linkFieldPrefix)
}

// LinkedIDs returns the items c links to, in field order, from its
// govault.link.N fields. Numbering must start at 1 without gaps, as the
// convention requires; an invalid value ends the list there.
func LinkedIDs(c *Cipher) []string {
	if c == nil {
		return nil
	}
	byNumber := map[int]string{}
	for _, f := range c.Fields {
		if !IsLinkFieldName(f.Name) {
			continue
		}
		n, err := strconv.Atoi(strings.TrimPrefix(strings.ToLower(f.Name), linkFieldPrefix))
		if err != nil || n < 1 {
			continue
		}
		id, ok := strings.CutPrefix(f.Value, "govault://cipher/")
		if !ok || id == "" {
			continue
		}
		byNumber[n] = id
	}
	var ids []string
	for n := 1; ; n++ {
		id, ok := byNumber[n]
		if !ok {
			break
		}
		ids = append(ids, id)
	}
	return ids
}

// SSHStoredPassphrase returns the passphrase stored on the SSH key item
// itself, or "".
func SSHStoredPassphrase(c *Cipher) string {
	if c == nil {
		return ""
	}
	for _, f := range c.Fields {
		if f.Name == SSHKeyPassphraseField {
			return f.Value
		}
	}
	return ""
}

// ResolveSSHPrivateKey returns the key's private PEM unlocked: unchanged
// when unencrypted, or decrypted with a candidate passphrase. Candidates
// are the passphrase stored on the key item, then the passwords of the
// login items the key links to, in link order. byID must hold clones
// whose hidden passwords are blanked (as AllCiphers returns), so a hidden
// login's password can never be used here. The second result is false
// when no candidate unlocks the key.
func ResolveSSHPrivateKey(c *Cipher, byID map[string]*Cipher) (string, bool) {
	if c == nil || c.SSHKey == nil || c.SSHKey.PrivateKey == "" {
		return "", false
	}
	var candidates []string
	if pass := SSHStoredPassphrase(c); pass != "" {
		candidates = append(candidates, pass)
	}
	for _, id := range LinkedIDs(c) {
		linked := byID[id]
		if linked == nil || linked.Login == nil || linked.HidePassword || linked.Login.Password == "" {
			continue
		}
		candidates = append(candidates, linked.Login.Password)
	}
	return gen.UnlockSSHPrivateKey(c.SSHKey.PrivateKey, candidates)
}
