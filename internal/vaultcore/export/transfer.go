package export

import (
	"github.com/txchen/govault/internal/vaultcore/state"
)

// TransferCopy prepares an item for saving under another account: the
// export round trip drops the source account's folder, organization,
// collections, dates and per-item key, and attachments are not carried
// (they stay with the original). Passkeys keep their decrypted fields and
// are sealed under the new account's key on save. An item with a passkey
// that does not fully decrypt reports false, so a broken passkey is never
// silently copied.
func TransferCopy(c *state.Cipher) (*state.Cipher, bool) {
	if c == nil {
		return nil, false
	}
	if c.Login != nil {
		for _, f := range c.Login.Fido2Credentials {
			if len(f.Unreadable) > 0 {
				return nil, false
			}
		}
	}
	it := FromCipher(c)
	it.ID = ""
	it.OrganizationID = nil
	it.CollectionIDs = nil
	it.FolderID = nil
	it.ArchivedDate = nil
	it.DeletedDate = nil
	it.RevisionDate = nil
	it.CreationDate = nil
	cp := it.content()
	cp.Attachments = nil
	return cp, true
}
