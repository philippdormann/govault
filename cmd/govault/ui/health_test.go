package ui

import (
	"strings"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func TestHealthViewCountsAndOpensFlaggedItem(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	add := func(c *state.Cipher) {
		svc.ciphers[c.ID] = c
		svc.order = append(svc.order, c.ID)
	}
	add(&state.Cipher{ID: "c-gitlab", Type: api.CipherTypeLogin, Name: "GitLab", Login: &state.Login{Password: "gh-secret-password"}})
	add(&state.Cipher{ID: "c-router", Type: api.CipherTypeLogin, Name: "Router", Login: &state.Login{Password: "admin", URIs: []state.LoginURI{{URI: "http://router.example.net"}}}})
	add(&state.Cipher{ID: "c-old-card", Type: api.CipherTypeCard, Name: "Old Card", Card: &state.Card{ExpMonth: "1", ExpYear: "2020"}})

	var model *AppModel
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		model = NewAppModel(cx, svc, PlatformHooks{})
		model.MainWinVisible.Set(true)
		model.RefreshVaultData()
		return MainWindowView(cx, model)
	}, nsgotest.Size(1100, 900))

	app.WaitFor("id:sidebar-health >> text:5", 2*time.Second)
	app.Press("id:sidebar-health")
	app.WaitFor("id:health-view", 2*time.Second)
	for id, want := range map[string]string{"reused": "2", "weak": "1", "cards": "1", "unsecured": "1"} {
		app.Find("id:health-count-" + id + " >> text:" + want)
	}
	app.Find("id:health-view >> text:Expired 01/2020")
	if app.Exists("id:health-view >> text:gh-secret-password") {
		t.Fatal("health view shows a raw password")
	}

	app.Press("id:health-view >> text:Router >> nth=0")
	app.WaitUntil(2*time.Second, func() bool { c := model.ActiveCipher.Get(); return c != nil && c.ID == "c-router" })
	app.WaitFor("id:detail-view >> text:Router", 2*time.Second)
	if model.Route.Get() != RouteVault || model.SelectedID.Get() != "c-router" {
		t.Fatalf("route=%v selected=%q", model.Route.Get(), model.SelectedID.Get())
	}

	app.Post(func() {
		svc.ciphers["c-router"].Login.Password = "x7#Kq9!vLm2@Pz4w&Rt8"
		svc.ciphers["c-router"].Login.URIs = nil
		svc.ciphers["c-gitlab"].Login.Password = "Unique-Strong-Pass-123!"
		svc.ciphers["c-old-card"].DeletedDate = &time.Time{}
		model.RefreshVaultData()
		model.Route.Set(RouteHealth)
	})
	app.WaitFor("id:health-all-clear", 2*time.Second)
	if app.Exists("id:sidebar-health-badge") {
		t.Fatal("badge shown with no issues")
	}
}

func TestHealthMergeDuplicates(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	older := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	newer := older.Add(24 * time.Hour)
	add := func(c *state.Cipher) {
		svc.ciphers[c.ID] = c
		svc.order = append(svc.order, c.ID)
	}
	add(&state.Cipher{
		ID: "dup-old", Type: api.CipherTypeLogin, Name: "Example (old)", Notes: "other note",
		RevisionDate: &older,
		Login: &state.Login{
			Username: "sam@example.com", Password: "x7#Kq9!vLm2@Other8#Rt",
			URIs: []state.LoginURI{{URI: "https://example.com"}, {URI: "https://gist.example.com"}},
		},
	})
	add(&state.Cipher{
		ID: "dup-new", Type: api.CipherTypeLogin, Name: "Example", Notes: "keeper note",
		RevisionDate: &newer,
		Login: &state.Login{
			Username: "sam@example.com", Password: "K7#vLm2@Pz4wKeeper9!",
			URIs: []state.LoginURI{{URI: "https://example.com"}},
		},
	})
	// A read-only duplicate pair may not merge.
	for _, id := range []string{"ro-1", "ro-2"} {
		add(&state.Cipher{
			ID: id, Type: api.CipherTypeLogin, Name: "Shared " + id, ReadOnly: true,
			Login: &state.Login{Username: "lee", Password: "Shared-Password-123!",
				URIs: []state.LoginURI{{URI: "https://readonly.example.org"}}},
		})
	}

	app, _, _ := startSecurityApp(t, svc, PlatformHooks{})
	answers := []int{0, 1}
	app.OnAlert = func(core.AlertConfig) int { a := answers[0]; answers = answers[1:]; return a }

	app.Press("id:sidebar-health")
	app.WaitFor("id:health-view", 2*time.Second)
	app.WaitFor("id:health-merge-duplicates >> nth=0", 2*time.Second)
	if !app.Enabled("id:health-merge-duplicates >> nth=0") {
		t.Fatal("merge button disabled for a mergeable duplicate group")
	}
	if app.Enabled("id:health-merge-duplicates >> nth=1") {
		t.Fatal("merge button enabled for a read-only duplicate group")
	}

	// Cancelling the confirmation changes nothing.
	app.Press("id:health-merge-duplicates >> nth=0")
	app.Settle()
	if c, _ := svc.GetCipher("dup-old"); c.DeletedDate != nil {
		t.Fatal("cancelled merge still trashed the other login")
	}

	app.Press("id:health-merge-duplicates >> nth=0")
	app.WaitUntil(2*time.Second, func() bool {
		c, err := svc.GetCipher("dup-old")
		return err == nil && c.DeletedDate != nil
	})
	keeper, err := svc.GetCipher("dup-new")
	if err != nil {
		t.Fatal(err)
	}
	if keeper.Login.Password != "K7#vLm2@Pz4wKeeper9!" {
		t.Fatal("merged login does not keep the newest password")
	}
	if !strings.Contains(keeper.Notes, "keeper note") || !strings.Contains(keeper.Notes, "other note") {
		t.Fatalf("merged notes = %q", keeper.Notes)
	}
	if len(keeper.Login.URIs) != 2 {
		t.Fatalf("merged URIs = %+v", keeper.Login.URIs)
	}
	found := false
	for _, h := range keeper.PasswordHistory {
		found = found || h.Password == "x7#Kq9!vLm2@Other8#Rt"
	}
	if !found {
		t.Fatalf("merged password history = %+v", keeper.PasswordHistory)
	}
	app.WaitUntil(2*time.Second, func() bool {
		return !app.Exists("id:health-view >> text:Example (old)")
	})
}
