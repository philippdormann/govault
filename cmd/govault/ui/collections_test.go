package ui

import (
	"slices"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/txchen/govault/internal/vaultcore/state"
)

// collectionSetup gives the mock vault one organization with two
// collections, as a synced account would.
func collectionSetup(t *testing.T, app *nsgotest.App, m *AppModel, svc *mockVaultService) {
	t.Helper()
	svc.mu.Lock()
	svc.organizations = []state.Organization{{ID: "org-1", Name: "Acme", Type: 2, Enabled: true}}
	svc.collections = []state.Collection{
		{ID: "col-eng", OrganizationID: "org-1", Name: "Engineering"},
		{ID: "col-sec", OrganizationID: "org-1", Name: "Secrets"},
	}
	svc.mu.Unlock()
	app.Post(m.RefreshVaultData)
	app.WaitFor("id:sidebar-collection >> text:Engineering", 2*time.Second)
}

func cipherOrgCollections(svc *mockVaultService, id string) (string, []string) {
	svc.mu.RLock()
	defer svc.mu.RUnlock()
	c := svc.ciphers[id]
	if c == nil {
		return "", nil
	}
	org := ""
	if c.OrganizationID != nil {
		org = *c.OrganizationID
	}
	return org, append([]string(nil), c.CollectionIDs...)
}

func collectionRowSel(name string) string { return "id:sidebar-collection >> text:" + name }

// Dragging a personal item onto a collection shares it into the
// organization there.
func TestDragPersonalItemToCollection(t *testing.T) {
	app, m, svc := selectionApp(t)
	collectionSetup(t, app, m, svc)

	app.Press(row("Alpha"))
	app.DragTo(row("Alpha"), collectionRowSel("Engineering"))

	app.WaitUntil(2*time.Second, func() bool {
		org, cols := cipherOrgCollections(svc, "c-alpha")
		return org == "org-1" && slices.Equal(cols, []string{"col-eng"})
	})
	app.WaitUntil(2*time.Second, func() bool { return m.ListSelection.Len() == 0 })
	app.WaitFor("text:1 item moved", 2*time.Second)
}

// An organization item gains collections by dragging, joining twice is a
// no-op, and an item of another organization does not move.
func TestDragOrgItemBetweenCollections(t *testing.T) {
	app, m, svc := selectionApp(t)
	collectionSetup(t, app, m, svc)
	org := "org-1"
	svc.mu.Lock()
	svc.ciphers["c-charlie"].OrganizationID = &org
	svc.ciphers["c-charlie"].CollectionIDs = []string{"col-eng"}
	svc.mu.Unlock()
	app.Post(m.RefreshVaultData)

	app.DragTo(row("Charlie"), collectionRowSel("Secrets"))
	app.WaitUntil(2*time.Second, func() bool {
		_, cols := cipherOrgCollections(svc, "c-charlie")
		return len(cols) == 2
	})

	// Already there: nothing changes and the selection stays.
	app.Press(row("Charlie"))
	app.DragTo(row("Charlie"), collectionRowSel("Secrets"))
	if _, cols := cipherOrgCollections(svc, "c-charlie"); len(cols) != 2 {
		t.Fatalf("collections after a repeat drag = %v", cols)
	}
	if got := selected(m); !slices.Equal(got, []string{"c-charlie"}) {
		t.Fatalf("selection after a no-op collection drag = %v", got)
	}

	// Another organization's item: the collection does not take it.
	other := "org-other"
	svc.mu.Lock()
	svc.ciphers["c-delta"].OrganizationID = &other
	svc.mu.Unlock()
	app.Post(m.RefreshVaultData)
	app.Press(row("Delta"))
	app.DragTo(row("Delta"), collectionRowSel("Engineering"))
	org, cols := cipherOrgCollections(svc, "c-delta")
	if org != "org-other" || len(cols) != 0 {
		t.Fatalf("other-org item after the drag: org %q cols %v", org, cols)
	}
	if got := selected(m); !slices.Equal(got, []string{"c-delta"}) {
		t.Fatalf("selection after a rejected collection drag = %v", got)
	}
}

// Handing a personal item to an organization in the editor shares it
// there with the edited fields.
func TestEditorMovesPersonalItemToOrganization(t *testing.T) {
	app, m, svc := selectionApp(t)
	collectionSetup(t, app, m, svc)

	app.Press(row("Alpha"))
	app.Post(func() { m.StartEditCipher(m.Scope) })
	app.WaitFor("id:editor-owner", 2*time.Second)
	app.Press("id:editor-owner")
	app.Press("role:option Acme")
	app.WaitFor("id:editor-collection >> text:Engineering", 2*time.Second)
	app.Press("id:editor-collection >> text:Engineering")
	app.Post(func() {
		m.MutateDraft(func(d *EditDraft) { d.Name = "Alpha Shared" })
	})
	app.Press("id:editor-save")

	app.WaitUntil(2*time.Second, func() bool {
		org, cols := cipherOrgCollections(svc, "c-alpha")
		return org == "org-1" && slices.Equal(cols, []string{"col-eng"})
	})
	svc.mu.RLock()
	name := svc.ciphers["c-alpha"].Name
	svc.mu.RUnlock()
	if name != "Alpha Shared" {
		t.Fatalf("name after the move = %q, want the editor's edit kept", name)
	}
}

// A new item can be created straight in an organization collection, and
// saving an organization item with no collection checked is refused.
func TestEditorCreatesOrganizationItem(t *testing.T) {
	app, m, svc := selectionApp(t)
	collectionSetup(t, app, m, svc)

	app.Press("id:toolbar-new-item")
	app.WaitFor("id:editor-owner", 2*time.Second)
	app.Press("id:editor-owner")
	app.Press("role:option Acme")
	app.WaitFor("id:editor-collection >> text:Secrets", 2*time.Second)
	app.Type("id:editor-name", "New Shared")

	app.Press("id:editor-save")
	app.WaitFor("text:Select at least one collection.", 2*time.Second)

	app.Press("id:editor-collection >> text:Secrets")
	app.Press("id:editor-save")
	app.WaitUntil(2*time.Second, func() bool {
		svc.mu.RLock()
		defer svc.mu.RUnlock()
		for _, c := range svc.ciphers {
			if c.Name == "New Shared" && c.OrganizationID != nil && *c.OrganizationID == "org-1" && slices.Equal(c.CollectionIDs, []string{"col-sec"}) {
				return true
			}
		}
		return false
	})
}

// An organization item's collections change in the editor while its
// owner stays put.
func TestEditorChangesOrganizationItemCollections(t *testing.T) {
	app, m, svc := selectionApp(t)
	collectionSetup(t, app, m, svc)
	org := "org-1"
	svc.mu.Lock()
	svc.ciphers["c-charlie"].OrganizationID = &org
	svc.ciphers["c-charlie"].CollectionIDs = []string{"col-eng"}
	svc.mu.Unlock()
	app.Post(m.RefreshVaultData)

	app.Press(row("Charlie"))
	app.Post(func() { m.StartEditCipher(m.Scope) })
	app.WaitFor("id:editor-owner-name", 2*time.Second)
	app.Find("text:Acme")
	app.Press("id:editor-collection >> text:Secrets")
	app.Press("id:editor-save")

	app.WaitUntil(2*time.Second, func() bool {
		_, cols := cipherOrgCollections(svc, "c-charlie")
		return len(cols) == 2 && slices.Contains(cols, "col-sec")
	})
}
