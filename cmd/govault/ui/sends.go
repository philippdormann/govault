package ui

import (
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/crypto"
	"github.com/txchen/govault/internal/vaultcore/state"
)

// OpenSends shows the account's sends and refreshes the list.
func (m *AppModel) OpenSends() {
	if m.LockState.Get() != state.StatusUnlocked {
		return
	}
	m.SendsOpen.Set(true)
	m.refreshSends()
}

func (m *AppModel) refreshSends() {
	if m.SendsBusy.Get() {
		return
	}
	gen := m.LockGeneration()
	m.SendsBusy.Set(true)
	go func() {
		views, err := m.Core.ListSends(context.Background())
		m.Scope.Post(func() {
			m.SendsBusy.Set(false)
			if !m.StillUnlocked(gen) {
				return
			}
			if err != nil {
				m.ShowToast(ui.ToastError, locales.SendsLoadFailed(m.Scope), m.errorText(err))
				return
			}
			m.SendsList.Set(views)
		})
	}()
}

func (m *AppModel) copySendLink(view state.SendView) {
	if view.URL != "" {
		m.CopyPlainValue(locales.SendLinkCopied(m.Scope), view.URL)
	}
}

func (m *AppModel) toggleSendDisabled(view state.SendView) {
	gen := m.LockGeneration()
	m.SendsBusy.Set(true)
	go func() {
		err := m.Core.SetSendDisabled(context.Background(), view.ID, !view.Disabled)
		m.Scope.Post(func() {
			m.SendsBusy.Set(false)
			if !m.StillUnlocked(gen) {
				return
			}
			if err != nil {
				m.ShowToast(ui.ToastError, locales.SendUpdateFailed(m.Scope), m.errorText(err))
				return
			}
			m.refreshSends()
		})
	}()
}

func (m *AppModel) removeSendPassword(view state.SendView) {
	gen := m.LockGeneration()
	m.SendsBusy.Set(true)
	go func() {
		err := m.Core.RemoveSendPassword(context.Background(), view.ID)
		m.Scope.Post(func() {
			m.SendsBusy.Set(false)
			if !m.StillUnlocked(gen) {
				return
			}
			if err != nil {
				m.ShowToast(ui.ToastError, locales.SendUpdateFailed(m.Scope), m.errorText(err))
				return
			}
			m.ShowToast(ui.ToastSuccess, locales.SendPasswordRemoved(m.Scope), "")
			m.refreshSends()
		})
	}()
}

func (m *AppModel) confirmDeleteSend(view state.SendView) {
	m.SendDeleteID.Set(view.ID)
}

func (m *AppModel) deleteSendConfirmed() {
	id := m.SendDeleteID.Get()
	m.SendDeleteID.Set("")
	if id == "" {
		return
	}
	gen := m.LockGeneration()
	m.SendsBusy.Set(true)
	go func() {
		err := m.Core.DeleteSend(context.Background(), id)
		m.Scope.Post(func() {
			m.SendsBusy.Set(false)
			if !m.StillUnlocked(gen) {
				return
			}
			if err != nil {
				m.ShowToast(ui.ToastError, locales.SendDeleteFailed(m.Scope), m.errorText(err))
				return
			}
			m.refreshSends()
		})
	}()
}

// OpenSendForItems starts a send from the given items, prefilling the form
// with each item's shareable text: a login's username and password, a
// card's number details, a note's text, an SSH key's public key. A hidden
// password is never prefilled, and a reprompt item's password asks for the
// master password first, as copying it does. Nothing is sent until the
// form is confirmed, and the text stays editable there.
func (m *AppModel) OpenSendForItems(cx *core.Scope, items []*state.Cipher) {
	var lines []string
	var gate *state.Cipher
	for _, c := range items {
		if c == nil || c.DeletedDate != nil {
			continue
		}
		hidden := m.PasswordHidden(c)
		text := ""
		switch {
		case c.Login != nil:
			parts := []string{}
			if c.Login.Username != "" {
				parts = append(parts, c.Login.Username)
			}
			if c.Login.Password != "" && !hidden {
				parts = append(parts, c.Login.Password)
				if c.Reprompt == 1 && gate == nil {
					gate = c
				}
			}
			text = strings.Join(parts, "\n")
		case c.Card != nil:
			parts := []string{c.Card.Number, c.Card.ExpMonth + "/" + c.Card.ExpYear, c.Card.Code}
			text = strings.Join(nonEmptyStrings(parts), "\n")
		case c.Identity != nil:
			name := strings.TrimSpace(c.Identity.FirstName + " " + c.Identity.LastName)
			parts := []string{name, c.Identity.Email, c.Identity.Phone}
			text = strings.Join(nonEmptyStrings(parts), "\n")
		case c.SSHKey != nil:
			text = c.SSHKey.PublicKey
		case c.Notes != "":
			text = c.Notes
		}
		if text != "" {
			lines = append(lines, text)
		}
	}
	if len(lines) == 0 {
		m.ShowToast(ui.ToastError, locales.SendTextRequired(m.Scope), "")
		return
	}
	open := func() {
		m.OpenSendCreate(strings.Join(lines, "\n\n"))
		if len(items) == 1 && items[0] != nil {
			m.SendName.Set(items[0].Name)
		}
	}
	if gate != nil {
		m.GateReprompt(cx, gate, RepromptCopyPassword, open)
		return
	}
	open()
}

func nonEmptyStrings(parts []string) []string {
	out := parts[:0]
	for _, p := range parts {
		if strings.TrimSpace(p) != "" {
			out = append(out, p)
		}
	}
	return out
}

// OpenSendCreate shows the create-send form, optionally prefilled with text.
func (m *AppModel) OpenSendCreate(prefillText string) {
	m.SendFormType.Set("text")
	m.SendName.Set("")
	m.SendText.Set(prefillText)
	m.SendPassword.Set("")
	m.SendMaxAccess.Set("")
	m.SendDeletion.Set("7d")
	m.SendExpiration.Set("never")
	m.SendHidden.Set(false)
	m.SendHideEmail.Set(false)
	m.SendFileName.Set("")
	m.sendFileData = nil
	m.SendCreateOpen.Set(true)
}

func sendPresetDuration(key string) time.Duration {
	switch key {
	case "1h":
		return time.Hour
	case "1d":
		return 24 * time.Hour
	case "7d":
		return 7 * 24 * time.Hour
	case "14d":
		return 14 * 24 * time.Hour
	case "30d":
		return 30 * 24 * time.Hour
	}
	return 0
}

func (m *AppModel) pickSendFile(cx *core.Scope) {
	cx.PickFiles(core.PickFilesOptions{Title: locales.SendChooseFile(cx), Button: locales.SendChooseFileButton(cx)}, func(files []core.File, err error) {
		if err != nil {
			m.ShowToast(ui.ToastError, locales.CouldNotOpenFile(cx), m.errorText(err))
			return
		}
		if len(files) == 0 {
			return
		}
		f := files[0]
		gen := m.LockGeneration()
		go func() {
			var data []byte
			var rerr error
			if f.Temporary && f.Path != "" {
				defer removeTemp(f.Path)
			}
			rc, oerr := f.Open()
			if oerr != nil {
				rerr = oerr
			} else {
				data, rerr = io.ReadAll(io.LimitReader(rc, api.MaxAttachmentSize+1))
				_ = rc.Close()
			}
			m.Scope.Post(func() {
				if !m.StillUnlocked(gen) {
					crypto.ZeroBytes(data)
					return
				}
				if rerr != nil {
					m.ShowToast(ui.ToastError, locales.CouldNotOpenFile(cx), m.errorText(rerr))
					return
				}
				if len(data) > api.MaxAttachmentSize {
					crypto.ZeroBytes(data)
					m.ShowToast(ui.ToastError, locales.FileTooLarge(cx), locales.AttachmentLimit(cx))
					return
				}
				m.sendFileData = data
				m.SendFileName.Set(f.Name)
				if m.SendName.Get() == "" {
					m.SendName.Set(f.Name)
				}
			})
		}()
	})
}

func removeTemp(path string) {
	_ = os.Remove(path)
}

func (m *AppModel) submitSendCreate() {
	isFile := m.SendFormType.Get() == "file"
	if isFile && len(m.sendFileData) == 0 {
		m.ShowToast(ui.ToastError, locales.SendFileRequired(m.Scope), "")
		return
	}
	if !isFile && strings.TrimSpace(m.SendText.Get()) == "" {
		m.ShowToast(ui.ToastError, locales.SendTextRequired(m.Scope), "")
		return
	}
	req := state.SendCreate{
		Name:         m.SendName.Get(),
		Password:     m.SendPassword.Get(),
		HideEmail:    m.SendHideEmail.Get(),
		Hidden:       m.SendHidden.Get(),
		Text:         m.SendText.Get(),
		FileName:     m.SendFileName.Get(),
		DeletionDate: time.Now().Add(sendPresetDuration(m.SendDeletion.Get())),
	}
	if req.Name == "" {
		req.Name = req.FileName
	}
	if req.Name == "" {
		req.Name = locales.SendDefaultName(m.Scope)
	}
	if raw := strings.TrimSpace(m.SendMaxAccess.Get()); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			m.ShowToast(ui.ToastError, locales.SendMaxAccessInvalid(m.Scope), "")
			return
		}
		req.MaxAccessCount = &n
	}
	if exp := sendPresetDuration(m.SendExpiration.Get()); exp > 0 {
		t := time.Now().Add(exp)
		req.ExpirationDate = &t
	}
	data := append([]byte(nil), m.sendFileData...)
	gen := m.LockGeneration()
	m.SendsBusy.Set(true)
	go func() {
		defer crypto.ZeroBytes(data)
		var view state.SendView
		var err error
		if isFile {
			req.Data = data
			view, err = m.Core.CreateFileSend(context.Background(), req)
		} else {
			view, err = m.Core.CreateTextSend(context.Background(), req)
		}
		m.Scope.Post(func() {
			m.SendsBusy.Set(false)
			if !m.StillUnlocked(gen) {
				return
			}
			if err != nil {
				m.ShowToast(ui.ToastError, locales.SendCreateFailed(m.Scope), m.errorText(err))
				return
			}
			m.SendCreateOpen.Set(false)
			m.SendPassword.Set("")
			m.sendFileData = nil
			m.SendsOpen.Set(true)
			if view.URL != "" {
				m.CopyPlainValue(locales.SendCreatedCopied(m.Scope), view.URL)
			} else {
				m.ShowToast(ui.ToastSuccess, locales.SendCreated(m.Scope), "")
			}
			m.refreshSends()
		})
	}()
}

func sendsDialog(cx *core.Scope, m *AppModel) core.Node {
	return ui.Dialog{
		TestID: "sends-dialog",
		Open:   func() bool { return m.SendsOpen.Get() },
		OnOpenChange: func(open bool, _ base.Reason) {
			if !open {
				m.SendsOpen.Set(false)
			}
		},
		Title: locales.Sends(cx),
		Children: []core.Node{
			core.Dynamic(func(cx *core.Scope) core.Node {
				views := m.SendsList.Get()
				if len(views) == 0 {
					return core.Text{TestID: "sends-empty", Class: "text-[12px] text-gv-fg2", Content: locales.SendsEmpty(cx)}
				}
				rows := make([]core.Node, 0, len(views))
				for _, view := range views {
					rows = append(rows, sendRow(cx, m, view))
				}
				return core.View{TestID: "sends-list", Class: "gap-1", Children: rows}
			}),
		},
		Footer: []core.Node{
			ui.Button{Text: locales.Close(cx), Variant: ui.ButtonSecondary, OnPress: func() { m.SendsOpen.Set(false) }},
			ui.Button{TestID: "sends-refresh", Text: locales.Refresh(cx), Variant: ui.ButtonSecondary, Busy: m.SendsBusy.Get, OnPress: m.refreshSends},
			ui.Button{TestID: "sends-new", Text: locales.NewSend(cx), Variant: ui.ButtonPrimary, OnPress: func() { m.OpenSendCreate("") }},
		},
	}
}

func sendRow(cx *core.Scope, m *AppModel, view state.SendView) core.Node {
	meta := sendMeta(cx, view)
	row := core.View{
		TestID: "send-row",
		Class:  "flex-row items-center gap-2 px-2 py-1.5 rounded-lg",
		Children: []core.Node{
			core.View{Class: "flex-1 min-w-0 gap-0", Children: []core.Node{
				core.Text{Class: "text-[13px] font-medium text-gv-fg truncate", Content: displayOr(view.Name, "—")},
				core.Text{Class: "text-[11px] text-gv-fg2 truncate", Content: meta},
			}},
			ui.Button{TestID: "send-copy-link", Icon: lucide.Link2, Label: locales.CopySendLink(cx), Variant: ui.ButtonGhost, Side: 28, IconSize: 15, OnPress: func() { m.copySendLink(view) }},
		},
	}
	toggleLabel := locales.ActivateSend(cx)
	if !view.Disabled {
		toggleLabel = locales.DeactivateSend(cx)
	}
	row.Children = append(row.Children,
		ui.Button{TestID: "send-toggle", Icon: lucide.Ban, Label: toggleLabel, Variant: ui.ButtonGhost, Side: 28, IconSize: 15, OnPress: func() { m.toggleSendDisabled(view) }},
	)
	if view.HasPassword {
		row.Children = append(row.Children,
			ui.Button{TestID: "send-remove-password", Icon: lucide.KeyRound, Label: locales.RemoveSendPassword(cx), Variant: ui.ButtonGhost, Side: 28, IconSize: 15, OnPress: func() { m.removeSendPassword(view) }},
		)
	}
	row.Children = append(row.Children,
		ui.Button{TestID: "send-delete", Icon: lucide.Trash, Label: locales.DeleteSend(cx), Variant: ui.ButtonGhost, Side: 28, IconSize: 15, OnPress: func() { m.confirmDeleteSend(view) }},
	)
	return row
}

func displayOr(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}

func sendMeta(cx *core.Scope, view state.SendView) string {
	kind := locales.SendTextKind(cx)
	if view.Type == api.SendTypeFile {
		kind = locales.SendFileKind(cx)
		if view.FileName != "" {
			kind = view.FileName
		}
	}
	parts := []string{kind}
	if view.Disabled {
		parts = append(parts, locales.SendDisabled(cx))
	}
	access := fmt.Sprintf("%d", view.AccessCount)
	if view.MaxAccessCount != nil {
		access = fmt.Sprintf("%d / %d", view.AccessCount, *view.MaxAccessCount)
	}
	parts = append(parts, locales.SendAccesses(cx, access), locales.SendDeletesAt(cx, view.DeletionDate.Format("2006-01-02")))
	return strings.Join(parts, " · ")
}

func sendCreateDialog(cx *core.Scope, m *AppModel) core.Node {
	durationOptions := func(current string) []ui.Option[string] {
		keys := []string{"1h", "1d", "7d", "14d", "30d"}
		opts := make([]ui.Option[string], 0, len(keys))
		for _, k := range keys {
			opts = append(opts, ui.Option[string]{Value: k, Label: sendDurationLabel(cx, k)})
		}
		return opts
	}
	return ui.Dialog{
		TestID: "send-create-dialog",
		Open:   func() bool { return m.SendCreateOpen.Get() },
		OnOpenChange: func(open bool, _ base.Reason) {
			if !open {
				m.SendCreateOpen.Set(false)
				m.SendPassword.Set("")
			}
		},
		OnConfirm: m.submitSendCreate,
		Title:     locales.NewSend(cx),
		Children: []core.Node{
			formRow(locales.SendTypeLabel(cx), ui.Select[string]{
				TestID: "send-type", Label: locales.SendTypeLabel(cx), Style: core.Style{Width: core.Pct(100)},
				Options: []ui.Option[string]{
					{Value: "text", Label: locales.SendTextKind(cx)},
					{Value: "file", Label: locales.SendFileKind(cx)},
				},
				Value: m.SendFormType.Get, OnChange: m.SendFormType.Set,
			}),
			formRow(locales.Name(cx), ui.Input{
				TestID: "send-name", Placeholder: locales.SendDefaultName(cx), Style: core.Style{FlexGrow: 1},
				Value: m.SendName.Get, OnChange: m.SendName.Set,
			}),
			core.Show{
				When: func() bool { return m.SendFormType.Get() == "text" },
				Then: func(cx *core.Scope) core.Node {
					return formRow(locales.SendTextLabel(cx), ui.Input{
						TestID: "send-text", Multiline: true, Placeholder: locales.SendTextLabel(cx), Style: core.Style{FlexGrow: 1, Height: core.Pt(80)},
						Value: m.SendText.Get, OnChange: m.SendText.Set,
					})
				},
			},
			core.Show{
				When: func() bool { return m.SendFormType.Get() == "file" },
				Then: func(cx *core.Scope) core.Node {
					return formRow(locales.SendFileLabel(cx), core.View{Class: "flex-row items-center gap-2 flex-1", Children: []core.Node{
						ui.Button{TestID: "send-choose-file", Text: locales.SendChooseFileButton(cx), Variant: ui.ButtonSecondary, OnPress: func() { m.pickSendFile(cx) }},
						core.Text{TestID: "send-file-name", Class: "text-[12px] text-gv-fg2 truncate", ContentFunc: func() string {
							if n := m.SendFileName.Get(); n != "" {
								return n
							}
							return "—"
						}},
					}})
				},
			},
			formRow(locales.Password(cx), ui.Input{
				TestID: "send-password", Masked: true, Placeholder: locales.SendPasswordOptional(cx), Style: core.Style{FlexGrow: 1},
				OnBlur: settleSecureInput, Value: m.SendPassword.Get, OnChange: m.SendPassword.Set,
			}),
			formRow(locales.SendMaxAccess(cx), ui.Input{
				TestID: "send-max-access", Placeholder: locales.SendMaxAccessPlaceholder(cx), Style: core.Style{FlexGrow: 1},
				Value: m.SendMaxAccess.Get, OnChange: m.SendMaxAccess.Set,
			}),
			formRow(locales.SendDeletionLabel(cx), ui.Select[string]{
				TestID: "send-deletion", Label: locales.SendDeletionLabel(cx), Style: core.Style{Width: core.Pct(100)},
				Options: durationOptions("7d"), Value: m.SendDeletion.Get, OnChange: m.SendDeletion.Set,
			}),
			formRow(locales.SendExpirationLabel(cx), ui.Select[string]{
				TestID: "send-expiration", Label: locales.SendExpirationLabel(cx), Style: core.Style{Width: core.Pct(100)},
				Options: append([]ui.Option[string]{{Value: "never", Label: locales.Never(cx)}}, durationOptions("never")...),
				Value:   m.SendExpiration.Get, OnChange: m.SendExpiration.Set,
			}),
			core.Show{
				When: func() bool { return m.SendFormType.Get() == "text" },
				Then: func(cx *core.Scope) core.Node {
					return formRow(locales.SendHiddenLabel(cx), ui.Switch{
						TestID: "send-hidden", Label: locales.SendHiddenLabel(cx), Checked: m.SendHidden.Get, OnChange: m.SendHidden.Set,
					})
				},
			},
			formRow(locales.SendHideEmailLabel(cx), ui.Switch{
				TestID: "send-hide-email", Label: locales.SendHideEmailLabel(cx), Checked: m.SendHideEmail.Get, OnChange: m.SendHideEmail.Set,
			}),
		},
		Footer: []core.Node{
			ui.Button{Text: locales.Cancel(cx), Variant: ui.ButtonSecondary, OnPress: func() { m.SendCreateOpen.Set(false); m.SendPassword.Set("") }},
			ui.Button{TestID: "send-create-confirm", Text: locales.CreateSend(cx), Variant: ui.ButtonPrimary, Busy: m.SendsBusy.Get, OnPress: m.submitSendCreate},
		},
	}
}

func sendDurationLabel(cx *core.Scope, key string) string {
	switch key {
	case "1h":
		return locales.SendDuration1Hour(cx)
	case "1d":
		return locales.SendDuration1Day(cx)
	case "7d":
		return locales.SendDurationDays(cx, 7)
	case "14d":
		return locales.SendDurationDays(cx, 14)
	case "30d":
		return locales.SendDurationDays(cx, 30)
	}
	return key
}

func sendDeleteDialog(cx *core.Scope, m *AppModel) core.Node {
	return ui.Dialog{
		TestID: "send-delete-dialog",
		Open:   func() bool { return m.SendDeleteID.Get() != "" },
		OnOpenChange: func(open bool, _ base.Reason) {
			if !open {
				m.SendDeleteID.Set("")
			}
		},
		OnConfirm: m.deleteSendConfirmed,
		Title:     locales.DeleteSendTitle(cx),
		Children: []core.Node{
			core.Text{Class: "text-[12px] text-gv-fg2", Content: locales.DeleteSendMessage(cx)},
		},
		Footer: []core.Node{
			ui.Button{Text: locales.Cancel(cx), Variant: ui.ButtonSecondary, OnPress: func() { m.SendDeleteID.Set("") }},
			ui.Button{TestID: "send-delete-confirm", Text: locales.Delete(cx), Variant: ui.ButtonDanger, OnPress: m.deleteSendConfirmed},
		},
	}
}
