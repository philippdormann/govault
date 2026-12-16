package export

import (
	"testing"

	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func TestTransferCopyStripsAccountState(t *testing.T) {
	folderID, orgID := "folder-1", "org-1"
	c := &state.Cipher{
		ID: "item-1", Type: api.CipherTypeLogin, FolderID: &folderID, OrganizationID: &orgID,
		CollectionIDs: []string{"col-1"}, Favorite: true, Name: "Example",
		Attachments: []state.Attachment{{ID: "a1", FileName: "f.txt"}},
		Login: &state.Login{
			Username: "alice", Password: "pw",
			URIs:             []state.LoginURI{{URI: "https://example.com"}},
			Fido2Credentials: []state.Fido2Credential{{CredentialID: "cred", KeyValue: "key-material", RpID: "example.com"}},
		},
	}
	cp, ok := TransferCopy(c)
	if !ok {
		t.Fatal("TransferCopy refused")
	}
	if cp.ID != "" || cp.FolderID != nil || cp.OrganizationID != nil || len(cp.CollectionIDs) != 0 {
		t.Errorf("account state kept: %+v", cp)
	}
	if len(cp.Attachments) != 0 {
		t.Errorf("attachments carried: %+v", cp.Attachments)
	}
	if cp.Login == nil || cp.Login.Password != "pw" || len(cp.Login.Fido2Credentials) != 1 {
		t.Errorf("login = %+v", cp.Login)
	}
	if cp.Name != "Example" || !cp.Favorite {
		t.Errorf("name/favorite = %q %v", cp.Name, cp.Favorite)
	}
}

func TestTransferCopyRefusesUnreadablePasskey(t *testing.T) {
	c := &state.Cipher{
		Type: api.CipherTypeLogin, Name: "Broken",
		Login: &state.Login{Fido2Credentials: []state.Fido2Credential{{CredentialID: "c", Unreadable: []string{"keyValue"}}}},
	}
	if _, ok := TransferCopy(c); ok {
		t.Fatal("unreadable passkey copied")
	}
}
