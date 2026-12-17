package ui

import (
	"context"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/pgpagent"
	"github.com/txchen/govault/internal/vaultcore/state"
)

type gpgApproval struct {
	request pgpagent.SignRequest
	result  chan bool
}

// confirmGPGUse runs on a GPG agent connection's worker. Only the UI
// thread touches the pending prompt, and only one agent prompt (SSH or
// GPG) can be shown at a time.
func (m *AppModel) confirmGPGUse(ctx context.Context, request pgpagent.SignRequest) bool {
	prompt := &gpgApproval{request: request, result: make(chan bool, 1)}
	m.Scope.Post(func() {
		prefs := m.Prefs.Get()
		status := m.Core.Status()
		if ctx.Err() != nil || !prefs.GPGAgentEnabled || m.gpgApproval.Get() != nil || m.sshApproval.Get() != nil {
			prompt.result <- false
			return
		}
		if request.Locked {
			if !prefs.GPGAgentFollowVault || status != state.StatusLocked ||
				m.LockState.Get() != state.StatusLocked || m.LockBusy.Get() || m.LockPassword.Get() != "" || m.ReSignIn.Get() {
				prompt.result <- false
				return
			}
		} else {
			if status != state.StatusUnlocked || m.LockState.Get() != state.StatusUnlocked {
				prompt.result <- false
				return
			}
			if prefs.GPGAgentFollowVault {
				prompt.result <- true
				return
			}
		}
		if request.Locked {
			m.LockAutoFired = false
		}
		m.gpgApproval.Set(prompt)
		if m.Hooks.ShowGPGApproval != nil {
			m.Hooks.ShowGPGApproval()
		}
	})
	select {
	case approved := <-prompt.result:
		return approved && ctx.Err() == nil
	case <-ctx.Done():
		m.Scope.Post(func() {
			if m.gpgApproval.Get() == prompt {
				if prompt.request.Locked {
					m.LockAutoFired = true
				}
				m.gpgApproval.Set(nil)
			}
		})
		return false
	}
}

func (m *AppModel) finishGPGApproval(approved bool) {
	m.respondGPGApproval(m.gpgApproval.Get(), approved)
}

func (m *AppModel) respondGPGApproval(prompt *gpgApproval, approved bool) {
	if prompt != nil && prompt == m.gpgApproval.Get() {
		if !approved && prompt.request.Locked {
			m.LockAutoFired = true
		}
		m.gpgApproval.Set(nil)
		prompt.result <- approved
	}
}

func gpgApprovalDialog(cx *core.Scope, m *AppModel) core.Node {
	return core.Dynamic(func(cx *core.Scope) core.Node {
		prompt := m.gpgApproval.Get()
		if prompt == nil || prompt.request.Locked {
			return nil
		}
		title := locales.GpgSignTitle(cx)
		if prompt.request.Operation == "Decrypt" {
			title = locales.GpgDecryptTitle(cx)
		}
		return ui.Dialog{
			TestID:      "gpg-sign-approval",
			Open:        func() bool { return true },
			Title:       title,
			Description: locales.GpgAgentDescription(cx),
			OnOpenChange: func(open bool, _ base.Reason) {
				if !open {
					m.respondGPGApproval(prompt, false)
				}
			},
			Children: []core.Node{
				core.Func(func(cx *core.Scope) core.Node {
					cx.OnKey("escape", func() { m.respondGPGApproval(prompt, false) })
					return nil
				}),
				core.Text{
					Class:    "text-[13px] font-medium text-gv-fg",
					MaxLines: 1,
					Content:  prompt.request.Comment,
				},
				core.Text{
					Class:   "text-[12px] text-gv-fg2",
					Content: prompt.request.Fingerprint,
				},
				core.Text{
					Class:    "text-[12px] text-gv-fg2",
					MaxLines: 3,
					Content:  prompt.request.Description,
				},
			},
			Footer: []core.Node{
				ui.Button{
					TestID:  "gpg-sign-deny",
					Text:    locales.SshSignDeny(cx),
					Variant: ui.ButtonSecondary,
					OnPress: func() { m.respondGPGApproval(prompt, false) },
				},
				ui.Button{
					TestID:  "gpg-sign-allow",
					Text:    locales.SshSignAllowOnce(cx),
					Variant: ui.ButtonPrimary,
					OnPress: func() { m.respondGPGApproval(prompt, true) },
				},
			},
		}
	})
}

func gpgUnlockNotice(m *AppModel) core.Node {
	return core.Dynamic(func(cx *core.Scope) core.Node {
		prompt := m.gpgApproval.Get()
		if prompt == nil || !prompt.request.Locked {
			return nil
		}
		cx.OnKey("escape", func() { m.respondGPGApproval(prompt, false) })
		return core.View{
			TestID: "gpg-unlock-notice",
			Class:  "items-center gap-2",
			Children: []core.Node{
				core.Text{Class: "text-center text-[13px] font-medium text-gv-fg", Content: locales.GpgUnlockTitle(cx)},
				core.Text{
					Class:   "text-[12px] text-gv-fg2",
					Content: prompt.request.Fingerprint,
				},
				ui.Button{
					TestID:  "gpg-unlock-deny",
					Text:    locales.SshSignDeny(cx),
					Variant: ui.ButtonSecondary,
					OnPress: func() { m.respondGPGApproval(prompt, false) },
				},
			},
		}
	})
}
