package ui

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/crypto"
	"github.com/txchen/govault/internal/vaultcore/export"
	"github.com/txchen/govault/internal/vaultcore/state"
)

// pendingTransfer is a copy or move to another account waiting for that
// account to unlock. The items are sealed under a one-off key that lives
// only in this process's memory, so while the vault sits locked on the
// target's unlock screen no plaintext item is kept: the sealed copies are
// useless without the key, and the key is wiped when the transfer ends.
type pendingTransfer struct {
	phase      int // 1: copy into the target; 2: trash the originals in the source
	move       bool
	sourceID   string
	targetID   string
	targetName string
	sealed     []string // each item JSON encrypted with key
	key        [64]byte
	count      int
	sourceIDs  []string // originals, for the move's second phase
}

func (p *pendingTransfer) wipe() {
	clear(p.key[:])
	for i := range p.sealed {
		p.sealed[i] = ""
	}
	p.sealed = nil
}

// transferAccountMenu is the "Copy to Account" / "Move to Account" submenu
// of the item and selection menus: one entry per other account on this
// device. Without another account there is no submenu.
func (m *AppModel) transferAccountMenu(cx *core.Scope, items []*state.Cipher, move bool) (desktop.MenuItem, bool) {
	accounts := m.Accounts()
	if len(accounts) < 2 || len(items) == 0 {
		return desktop.MenuItem{}, false
	}
	current := m.Prefs.Get().AccountID
	var servers map[string]string
	if len(accounts) > 1 {
		servers = m.serverLabels(accounts)
	}
	off := !m.writesAllowed()
	var sub []desktop.MenuItem
	for _, a := range accounts {
		if a.AccountID == current {
			continue
		}
		id, label := a.AccountID, a.Email
		if server := servers[id]; server != "" {
			label = fmt.Sprintf("%s (%s)", a.Email, server)
		}
		sub = append(sub, desktop.MenuItem{
			Label: label, Disabled: off,
			OnSelect: func() { m.beginTransfer(items, id, label, move) },
		})
	}
	if len(sub) == 0 {
		return desktop.MenuItem{}, false
	}
	title := locales.CopyToAccountMenu(cx)
	if move {
		title = locales.MoveToAccountMenu(cx)
	}
	return desktop.MenuItem{Label: title, Items: sub}, true
}

// transferSkipReason reports why an item cannot be transferred, or "".
func (m *AppModel) transferEligible(c *state.Cipher) bool {
	if c == nil || c.DeletedDate != nil {
		return false
	}
	// Copying an item whose passwords are hidden would make them visible
	// in the other account, so it is refused.
	if m.PasswordHidden(c) {
		return false
	}
	_, ok := export.TransferCopy(c)
	return ok
}

// beginTransfer seals copies of the eligible items and switches to the
// target account; resumePendingTransfer finishes the job on unlock.
func (m *AppModel) beginTransfer(items []*state.Cipher, targetID, targetLabel string, move bool) {
	if !m.writesAllowed() || m.Prefs.Get().AccountID == targetID {
		return
	}
	// One transfer at a time.
	if m.pendingTransfer != nil {
		m.ShowToast(ui.ToastError, locales.TransferInProgress(m.Scope), "")
		return
	}
	key, err := crypto.GenerateSymmetricKey()
	if err != nil {
		m.ShowToast(ui.ToastError, locales.TransferFailed(m.Scope), m.errorText(err))
		return
	}
	rawKey := key.Bytes()
	key.Zero()
	p := &pendingTransfer{
		phase: 1, move: move,
		sourceID: m.Prefs.Get().AccountID, targetID: targetID, targetName: targetLabel,
		key: rawKey,
	}
	skipped := 0
	for _, c := range items {
		if !m.transferEligible(c) {
			skipped++
			continue
		}
		cp, ok := export.TransferCopy(c)
		if !ok {
			skipped++
			continue
		}
		plain, err := json.Marshal(cp)
		if err != nil {
			skipped++
			continue
		}
		k, err := crypto.SymmetricKeyFromBytes(rawKey[:])
		if err != nil {
			crypto.ZeroBytes(plain)
			skipped++
			continue
		}
		enc, err := crypto.EncryptBytes(plain, k)
		k.Zero()
		crypto.ZeroBytes(plain)
		if err != nil {
			skipped++
			continue
		}
		p.sealed = append(p.sealed, enc.String())
		p.sourceIDs = append(p.sourceIDs, c.ID)
	}
	p.count = len(p.sealed)
	if p.count == 0 {
		p.wipe()
		m.ShowToast(ui.ToastError, locales.TransferNoneEligible(m.Scope), "")
		return
	}
	m.pendingTransfer = p
	if skipped > 0 {
		m.ShowToast(ui.ToastInfo, locales.TransferSkipped(m.Scope, skipped), "")
	}
	m.ShowToast(ui.ToastInfo, locales.TransferUnlockTarget(m.Scope, targetLabel), "")
	m.SwitchAccount(targetID)
}

// resumePendingTransfer runs when the vault unlocks: phase 1 saves the
// copies under the target account (and, for a move, switches back);
// phase 2 trashes the originals under the source account.
func (m *AppModel) resumePendingTransfer() {
	p := m.pendingTransfer
	if p == nil {
		return
	}
	current := m.Prefs.Get().AccountID
	switch p.phase {
	case 1:
		if current != p.targetID {
			m.abortPendingTransfer()
			return
		}
		m.pendingTransfer = nil
		m.runTransferCopy(p)
	case 2:
		if current != p.sourceID {
			m.abortPendingTransfer()
			return
		}
		m.pendingTransfer = nil
		m.runTransferTrash(p)
	}
}

func (m *AppModel) abortPendingTransfer() {
	if p := m.pendingTransfer; p != nil {
		p.wipe()
		m.pendingTransfer = nil
	}
}

func (m *AppModel) runTransferCopy(p *pendingTransfer) {
	key, err := crypto.SymmetricKeyFromBytes(p.key[:])
	if err != nil {
		p.wipe()
		return
	}
	defer key.Zero()
	var copies []*state.Cipher
	for _, sealed := range p.sealed {
		enc, err := crypto.ParseEncString(sealed)
		if err != nil {
			continue
		}
		plain, err := crypto.DecryptBytes(enc, key)
		if err != nil {
			continue
		}
		var cp state.Cipher
		if err := json.Unmarshal(plain, &cp); err == nil {
			copies = append(copies, &cp)
		}
		crypto.ZeroBytes(plain)
	}
	p.wipe()
	if len(copies) == 0 {
		return
	}
	gen := m.LockGeneration()
	go func() {
		done := 0
		for _, cp := range copies {
			if _, err := m.Core.SaveCipher(context.Background(), cp); err == nil {
				done++
			}
		}
		m.Scope.Post(func() {
			if !m.StillUnlocked(gen) {
				return
			}
			m.RefreshVaultData()
			if p.move {
				// Switch back; phase 2 completes on the source unlock.
				// The sealed copies are gone, only the originals' IDs
				// (in p.sourceIDs, kept in the pending value we restore)
				// are needed there.
				p.phase = 2
				p.key = [64]byte{}
				m.pendingTransfer = p
				m.ShowToast(ui.ToastSuccess, locales.TransferCopiedCount(m.Scope, done), "")
				m.SwitchAccount(p.sourceID)
				return
			}
			m.ShowToast(ui.ToastSuccess, locales.TransferCopiedCount(m.Scope, done), "")
		})
	}()
}

func (m *AppModel) runTransferTrash(p *pendingTransfer) {
	gen := m.LockGeneration()
	ids := append([]string(nil), p.sourceIDs...)
	go func() {
		done := 0
		for _, id := range ids {
			if err := m.Core.SoftDeleteCipher(context.Background(), id); err == nil {
				done++
			}
		}
		m.Scope.Post(func() {
			if !m.StillUnlocked(gen) {
				return
			}
			m.RefreshVaultData()
			m.ShowToast(ui.ToastSuccess, locales.TransferMovedCount(m.Scope, done), "")
		})
	}()
}
