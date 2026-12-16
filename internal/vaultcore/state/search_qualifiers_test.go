package state

import (
	"slices"
	"testing"

	"github.com/txchen/govault/internal/vaultcore/api"
)

func qualifierVault() map[string]*Cipher {
	return map[string]*Cipher{
		"gh": {ID: "gh", Type: api.CipherTypeLogin, Name: "GitHub", Notes: "shared access key",
			Login: &Login{Username: "alice@example.com", Password: "gh-secret",
				URIs: []LoginURI{{URI: "https://github.com/login"}}},
			Fields: []CustomField{
				{Name: "Tag", Value: "work", Type: 0},
				{Name: "region", Value: "eu-west", Type: 0},
			},
			Attachments: []Attachment{{ID: "a1", FileName: "recovery-codes.txt"}},
			FolderID:    strptr("f-work"), OrganizationID: strptr("org1"), CollectionIDs: []string{"col1"}},
		"bank": {ID: "bank", Type: api.CipherTypeLogin, Name: "José Bank", Reprompt: 1,
			Login: &Login{Username: "jose", Password: "bank-secret",
				URIs: []LoginURI{{URI: "https://www.josebank.example"}}}},
		"card": {ID: "card", Type: api.CipherTypeCard, Name: "Travel",
			Card: &Card{Brand: "Amex", Number: "378282246310005", CardholderName: "Jo Traveller"}},
		"ssh": {ID: "ssh", Type: api.CipherTypeSSHKey, Name: "Deploy key",
			SSHKey: &SSHKey{PrivateKey: "privkeymaterial", PublicKey: "ssh-ed25519 AAAA deploy", KeyFingerprint: "SHA256:fpsearchable"}},
	}
}

func strptr(s string) *string { return &s }

func foundNamed(ciphers map[string]*Cipher, query string) []string {
	names := searchNames{
		folders:     map[string]string{"f-work": "Work Servers"},
		orgs:        map[string]string{"org1": "Acme Org"},
		collections: map[string]string{"col1": "Infra"},
		account:     "alice@example.com",
	}
	var ids []string
	for _, s := range searchCiphersNamed(ciphers, query, SearchFilter{}, func(c *Cipher) bool { return c.HidePassword }, names) {
		ids = append(ids, s.ID)
	}
	slices.Sort(ids)
	return ids
}

func TestSearchQualifiers(t *testing.T) {
	cases := map[string][]string{
		"title:github":          {"gh"},
		"name:git":              {"gh"},
		"username:alice":        {"gh"},
		"email:alice@example":   {"gh"},
		"url:github.com/login":  {"gh"},
		"domain:github.com":     {"gh"},
		"host:github.com":       {"gh"},
		"note:shared":           {"gh"},
		`note:"shared access"`:  {"gh"},
		"field:eu-west":         {"gh"},
		"field:region":          {"gh"},
		"attachment:recovery":   {"gh"},
		"tag:work":              {"gh"},
		"folder:servers":        {"gh"},
		"organization:acme":     {"gh"},
		"org:acme":              {"gh"},
		"collection:infra":      {"gh"},
		"account:alice@example": {"bank", "card", "gh", "ssh"}, // every item is in the one account
		"password:gh-secret":    {"gh"},
		"ssh:fpsearchable":      {"ssh"},
		"card-number:37828":     {"card"},
		"card-brand:amex":       {"card"},
		"github work":           {"gh"}, // plain AND across fields
		`"shared access"`:       {"gh"},
		`"shared-access"`:       {"gh"},   // separators ignored in phrases
		"jose":                  {"bank"}, // accent folded in title
		"title:jose":            {"bank"},
	}
	for q, want := range cases {
		if got := foundNamed(qualifierVault(), q); !slices.Equal(got, want) {
			t.Errorf("search %q = %v, want %v", q, got, want)
		}
	}
}

func TestSearchQualifiersNegativeAndGuards(t *testing.T) {
	for q, want := range map[string][]string{
		"github -tag:work":      {},
		"github -domain:gitlab": {"gh"},
		"-title:github github":  {},
		"password:bank-secret":  {}, // reprompt item: password: never matches
		"note:shared -work":     {}, // plain "work" matches via Tag field name/value history? tag value searchable plain
		"type:login":            {}, // unknown qualifier is plain text: no item has both words type+login in one field set... title GitHub has neither
		"domain:example":        {"bank"},
		"username:jose":         {"bank"},
		"gh-secret":             {},       // plain terms never search passwords
		"378282246310005":       {"card"}, // plain still matches card number as before
		"ssh:privkeymaterial":   {},       // private keys are never searched
		`title:"git hub"`:       {},       // phrase is one field text "GitHub" normalized "github" != "git hub"
	} {
		if got := foundNamed(qualifierVault(), q); !slices.Equal(got, want) {
			t.Errorf("search %q = %v, want %v", q, got, want)
		}
	}
}
