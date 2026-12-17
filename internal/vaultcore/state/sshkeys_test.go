package state_test

import (
	"os"
	"testing"

	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/state"
)

const sshTestPassphrase = "correct horse battery staple"

func encryptedSSHItem(extra ...state.CustomField) *state.Cipher {
	data, err := os.ReadFile("../gen/testdata/encrypted_ed25519.pem")
	if err != nil {
		panic(err)
	}
	c := &state.Cipher{
		ID: "ssh1", Type: api.CipherTypeSSHKey, Name: "Deploy",
		SSHKey: &state.SSHKey{PrivateKey: string(data)},
		Fields: append([]state.CustomField{}, extra...),
	}
	return c
}

func loginItem(id, password string, hidden bool) *state.Cipher {
	return &state.Cipher{
		ID: id, Type: api.CipherTypeLogin, Name: "Server login", HidePassword: hidden,
		Login: &state.Login{Username: "deploy@10.1.1.1", Password: password},
	}
}

func TestResolveSSHPrivateKeyViaOwnField(t *testing.T) {
	c := encryptedSSHItem(state.CustomField{Name: state.SSHKeyPassphraseField, Value: sshTestPassphrase, Type: 1})
	resolved, ok := state.ResolveSSHPrivateKey(c, nil)
	if !ok || resolved == "" {
		t.Fatal("own-field passphrase did not resolve")
	}
}

func TestResolveSSHPrivateKeyViaLinkedLogin(t *testing.T) {
	c := encryptedSSHItem(state.CustomField{Name: "govault.link.1", Value: "govault://cipher/login1"})
	byID := map[string]*state.Cipher{"login1": loginItem("login1", sshTestPassphrase, false)}
	resolved, ok := state.ResolveSSHPrivateKey(c, byID)
	if !ok || resolved == "" {
		t.Fatal("linked login password did not resolve")
	}
	// A hidden login's password is blanked in AllCiphers clones and must
	// never be used, even if a caller passes the raw cipher.
	byID["login1"] = loginItem("login1", sshTestPassphrase, true)
	byID["login1"].Login.Password = ""
	if _, ok := state.ResolveSSHPrivateKey(c, byID); ok {
		t.Fatal("blanked hidden password resolved")
	}
	// Without the link, no resolution.
	bare := encryptedSSHItem()
	if _, ok := state.ResolveSSHPrivateKey(bare, byID); ok {
		t.Fatal("unlinked encrypted key resolved")
	}
}

func TestLinkedIDsParsing(t *testing.T) {
	c := &state.Cipher{Fields: []state.CustomField{
		{Name: "govault.link.2", Value: "govault://cipher/b"},
		{Name: "govault.link.1", Value: "govault://cipher/a"},
		{Name: "govault.link.4", Value: "govault://cipher/d"},
		{Name: "other", Value: "govault://cipher/z"},
		{Name: "govault.link.3", Value: "not-a-link"},
	}}
	got := state.LinkedIDs(c)
	if len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("LinkedIDs = %v, want [a b] (gap ends the list)", got)
	}
	if !state.IsLinkFieldName("govault.link.12") || state.IsLinkFieldName("govault.links.1") {
		t.Fatal("IsLinkFieldName wrong")
	}
}
