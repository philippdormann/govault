package ui

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/pgp"
	"github.com/txchen/govault/internal/vaultcore/pgpagent"
	"github.com/txchen/govault/internal/vaultcore/state"
)

type fakeGPGAgentHost struct {
	mu      sync.Mutex
	running bool
	keys    []pgpagent.Key
}

func (h *fakeGPGAgentHost) SocketPath() string { return "/tmp/govault-test/gpg-agent.sock" }
func (h *fakeGPGAgentHost) Start(pgpagent.ConfirmUse) error {
	h.mu.Lock()
	h.running = true
	h.mu.Unlock()
	return nil
}
func (h *fakeGPGAgentHost) Stop() { h.mu.Lock(); h.running, h.keys = false, nil; h.mu.Unlock() }
func (h *fakeGPGAgentHost) SetKeys(k []pgpagent.Key, _ bool) {
	h.mu.Lock()
	h.keys = k
	h.mu.Unlock()
}
func (h *fakeGPGAgentHost) Lock()  { h.Clear() }
func (h *fakeGPGAgentHost) Clear() { h.SetKeys(nil, false) }
func (h *fakeGPGAgentHost) state() (bool, []pgpagent.Key) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.running, h.keys
}

// Generating with a passphrase typed produces an encrypted key that
// the agent can still serve (unlocked via the stored passphrase).
func TestGenerateGPGKeyHonoursPassphrase(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	host := &fakeGPGAgentHost{}
	app, m, _ := startSecurityApp(t, svc, PlatformHooks{GPGAgent: host})
	app.Post(func() {
		m.openDraft(&EditDraft{IsNew: true, Type: api.CipherTypeSecureNote, GPG: true,
			Name: "Enc GPG", PGPName: "Enc", PGPEmail: "enc@example.com", PGPPassphrase: "pw-12345"})
		m.generateGPGKey()
		d := m.EditDraft.Get()
		if d == nil {
			t.Fatal("no draft after generate")
		}
		info, _, err := pgp.ParseArmor(d.PGPPrivate)
		if err != nil || !info.PrivateEncrypted {
			t.Fatalf("generated key not encrypted: info=%+v err=%v", info, err)
		}
		if d.PGPPublic == "" {
			t.Fatal("public key not filled")
		}
		saved, err := svc.SaveCipher(context.Background(), cipherFromDraft(d))
		if err != nil {
			t.Fatal(err)
		}
		stored, err := svc.GetCipher(saved.ID)
		if err != nil {
			t.Fatal(err)
		}
		if state.StoredGPGPassphrase(stored) != "pw-12345" {
			t.Fatalf("stored passphrase = %q", state.StoredGPGPassphrase(stored))
		}
		found := false
		for _, k := range m.agentGPGKeys() {
			if k.Comment == "Enc GPG" {
				found = true
				if _, err := pgp.UnlockEntity(k.PrivateArmor, ""); err != nil {
					t.Fatalf("served key still locked: %v", err)
				}
			}
		}
		if !found {
			t.Fatal("agent did not serve the unlocked GPG key")
		}
	})
	app.Settle()
}

func gpgTestCipher(t *testing.T, name, genPassphrase, storedPassphrase string, reprompt bool, mutate func(priv string) string) *state.Cipher {
	t.Helper()
	_, priv, _, err := pgp.GenerateWithOptions(pgp.GenerateOptions{
		Name: name, Email: strings.ToLower(name) + "@example.com", Passphrase: genPassphrase,
	})
	if err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		priv = mutate(priv)
	}
	c := &state.Cipher{
		Type: api.CipherTypeSecureNote, Name: name,
		SecureNote: &state.SecureNote{},
	}
	if reprompt {
		c.Reprompt = 1
	}
	for _, f := range pgp.SplitChunked(pgp.FieldPrivate, priv, 1) {
		c.Fields = append(c.Fields, state.CustomField{Name: f.Name, Value: f.Value, Type: f.Type})
	}
	if storedPassphrase != "" {
		c.Fields = append(c.Fields, state.CustomField{Name: pgp.FieldPassphrase, Value: storedPassphrase, Type: 1})
	}
	return c
}

func TestAgentGPGKeysEligibility(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	app, m, _ := startSecurityApp(t, svc, PlatformHooks{})
	app.Post(func() {
		expireImmediately := func(priv string) string {
			info, _, err := pgp.ParseArmor(priv)
			if err != nil {
				t.Fatal(err)
			}
			past := info.Created.Add(1500 * time.Millisecond)
			_, updated, err := pgp.SetExpiryWithPassphrase(priv, "", &past)
			if err != nil {
				t.Fatal(err)
			}
			return updated
		}
		items := []*state.Cipher{
			gpgTestCipher(t, "Plain", "", "", false, nil),
			gpgTestCipher(t, "EncStored", "pw", "pw", false, nil),
			gpgTestCipher(t, "EncLocked", "pw", "", false, nil),
			gpgTestCipher(t, "Reprompt", "", "", true, nil),
			gpgTestCipher(t, "Expired", "", "", false, expireImmediately),
		}
		for _, c := range items {
			if _, err := svc.SaveCipher(context.Background(), c); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(1100 * time.Millisecond)
		got := map[string]bool{}
		for _, k := range m.agentGPGKeys() {
			got[k.Comment] = true
		}
		if !got["Plain"] || !got["EncStored"] {
			t.Fatalf("served = %v, want Plain and EncStored", got)
		}
		for _, unwanted := range []string{"EncLocked", "Reprompt", "Expired"} {
			if got[unwanted] {
				t.Fatalf("%s served but must not be (served=%v)", unwanted, got)
			}
		}
	})
	app.Settle()
}

func TestGPGEditorExpiryAndPassphraseOps(t *testing.T) {
	exp := time.Now().Add(365 * 24 * time.Hour)
	_, priv, info, err := pgp.GenerateWithOptions(pgp.GenerateOptions{
		Name: "Jane", Email: "jane@example.com", Passphrase: "oldpw", ExpiresAt: &exp,
	})
	if err != nil {
		t.Fatal(err)
	}
	svc := newMockVaultService(state.StatusUnlocked)
	app, m, _ := startSecurityApp(t, svc, PlatformHooks{})
	app.Post(func() {
		m.openDraft(&EditDraft{IsNew: true, Type: api.CipherTypeSecureNote, GPG: true, Name: "Jane",
			PGPPrivate: priv, PGPPassphrase: "oldpw",
			PGPNewExpiry: info.Created.Add(30 * 24 * time.Hour).Format("2006-01-02")})
		m.setGPGExpiry()
		d := m.EditDraft.Get()
		updated, _, err := pgp.ParseArmor(d.PGPPrivate)
		if err != nil {
			t.Fatal(err)
		}
		if !updated.PrivateEncrypted {
			t.Fatal("key lost protection after expiry change")
		}
		if updated.Expires == nil || updated.Expires.Format("2006-01-02") != d.PGPNewExpiry {
			t.Fatalf("expires = %v, want date %s", updated.Expires, d.PGPNewExpiry)
		}
		if d.PGPPublic == "" {
			t.Fatal("public key not refreshed after expiry change")
		}
		m.MutateDraft(func(d *EditDraft) { d.PGPNewPassphrase = "newpw" })
		m.setGPGPassphrase()
		d = m.EditDraft.Get()
		if _, err := pgp.UnlockEntity(d.PGPPrivate, "newpw"); err != nil {
			t.Fatalf("new passphrase does not unlock: %v", err)
		}
		if d.PGPPassphrase != "newpw" || d.PGPNewPassphrase != "" {
			t.Fatalf("draft passphrase state = %q / %q", d.PGPPassphrase, d.PGPNewPassphrase)
		}
		// Wrong passphrase: error shown, draft untouched.
		before := d.PGPPrivate
		m.MutateDraft(func(d *EditDraft) { d.PGPPassphrase = "wrong" })
		m.setGPGExpiry()
		if m.EditDraft.Get().PGPPrivate != before {
			t.Fatal("draft changed despite wrong passphrase")
		}
		if m.EditError.Get() == "" {
			t.Fatal("wrong passphrase gave no error")
		}
		// Add a signing subkey and a user ID.
		m.MutateDraft(func(d *EditDraft) {
			d.PGPPassphrase = "newpw"
			d.PGPSubkeyKind = "sign"
			d.PGPName = "Jane Work"
			d.PGPEmail = "jane@work.example.com"
		})
		m.EditError.Set("")
		m.addGPGSubkey()
		if m.EditError.Get() != "" {
			t.Fatalf("add subkey error: %s", m.EditError.Get())
		}
		m.addGPGUserID()
		if m.EditError.Get() != "" {
			t.Fatalf("add user ID error: %s", m.EditError.Get())
		}
		updated, _, err = pgp.ParseArmor(m.EditDraft.Get().PGPPrivate)
		if err != nil {
			t.Fatal(err)
		}
		if len(updated.Subkeys) < 2 {
			t.Fatalf("subkeys = %+v", updated.Subkeys)
		}
		found := false
		for _, id := range updated.UserIDs {
			if strings.Contains(id, "jane@work.example.com") {
				found = true
			}
		}
		if !found {
			t.Fatalf("user IDs = %v", updated.UserIDs)
		}
	})
	app.Settle()
}

func TestGPGApprovalPromptFlow(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	app, m, _ := startSecurityApp(t, svc, PlatformHooks{})
	result := make(chan bool, 1)
	app.Post(func() {
		m.UpdatePrefs(func(p UserPrefs) UserPrefs {
			p.GPGAgentEnabled = true
			p.GPGAgentFollowVault = false
			return p
		})
		go func() {
			result <- m.confirmGPGUse(context.Background(), pgpagent.SignRequest{
				Comment: "Jane", Fingerprint: "AAAA", Operation: "Sign",
			})
		}()
	})
	app.WaitUntil(2*time.Second, func() bool { return m.gpgApproval.Get() != nil })
	app.Post(func() {
		prompt := m.gpgApproval.Get()
		if prompt == nil {
			t.Fatal("no approval prompt")
		}
		if prompt.request.Comment != "Jane" {
			t.Fatalf("prompt comment = %q", prompt.request.Comment)
		}
		m.respondGPGApproval(prompt, true)
	})
	app.WaitUntil(2*time.Second, func() bool { return m.gpgApproval.Get() == nil })
	select {
	case ok := <-result:
		if !ok {
			t.Fatal("request was denied")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("confirm never returned")
	}
	app.Settle()
}

func TestGPGCryptoOpsDialog(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	app, m, _ := startSecurityApp(t, svc, PlatformHooks{})
	app.Post(func() {
		_, priv, info, err := pgp.Generate("Jane Doe", "jane@example.com", nil)
		if err != nil {
			t.Fatal(err)
		}
		c := gpgTestCipher(t, "OpsKey", "", "", false, nil)
		_ = priv
		// Rebuild the item from the generated key above so signer and
		// fingerprint line up with the stored material.
		c = &state.Cipher{ID: "OpsKey", Type: api.CipherTypeSecureNote, Name: "OpsKey", SecureNote: &state.SecureNote{}}
		pub2, priv2, _, err := pgp.Generate("Jane Doe", "jane@example.com", nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = info
		for _, f := range pgp.SplitChunked(pgp.FieldPublic, pub2, 0) {
			c.Fields = append(c.Fields, state.CustomField{Name: f.Name, Value: f.Value, Type: f.Type})
		}
		for _, f := range pgp.SplitChunked(pgp.FieldPrivate, priv2, 1) {
			c.Fields = append(c.Fields, state.CustomField{Name: f.Name, Value: f.Value, Type: f.Type})
		}
		saved, err := svc.SaveCipher(context.Background(), c)
		if err != nil {
			t.Fatal(err)
		}
		c.ID = saved.ID
		m.openGPGOp(c, "sign")
		m.updateGPGOp(func(o *gpgOpState) { o.input = "dialog message" })
		m.runGPGOp()
		op := m.gpgOp.Get()
		if op.errText != "" {
			t.Fatalf("sign op error: %s", op.errText)
		}
		if !strings.Contains(op.output, "BEGIN PGP SIGNATURE") {
			t.Fatalf("sign output = %q", op.output)
		}
		sig := op.output
		m.openGPGOp(c, "verify")
		m.updateGPGOp(func(o *gpgOpState) { o.input = "dialog message"; o.input2 = sig })
		m.runGPGOp()
		op = m.gpgOp.Get()
		if op.errText != "" || op.signer == "" {
			t.Fatalf("verify op: err=%q signer=%q", op.errText, op.signer)
		}
	})
	app.Settle()
}
