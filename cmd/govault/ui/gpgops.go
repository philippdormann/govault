package ui

import (
	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/pgp"
	"github.com/txchen/govault/internal/vaultcore/state"
)

// gpgOpState is the crypto-operations dialog's state for one GPG item.
type gpgOpState struct {
	cipherID string
	op       string // "sign", "verify", "encrypt", "decrypt"
	input    string
	input2   string // signature, for verify
	output   string
	errText  string
	signer   string
	textMode bool
}

func (m *AppModel) openGPGOp(c *state.Cipher, op string) {
	if c == nil {
		return
	}
	m.gpgOp.Set(&gpgOpState{cipherID: c.ID, op: op})
}

func (m *AppModel) updateGPGOp(mutate func(*gpgOpState)) {
	op := m.gpgOp.Get()
	if op == nil {
		return
	}
	next := *op
	mutate(&next)
	m.gpgOp.Set(&next)
}

// runGPGOp executes the dialog's operation with the item's key material
// (private keys resolved through the stored passphrase or linked
// logins, as the agent does).
func (m *AppModel) runGPGOp() {
	op := m.gpgOp.Get()
	if op == nil {
		return
	}
	c, err := m.Core.GetCipher(op.cipherID)
	if err != nil || c == nil {
		m.updateGPGOp(func(o *gpgOpState) { o.errText = m.errorText(err) })
		return
	}
	pub, _, _ := state.StoredGPGKeys(c)
	byID := map[string]*state.Cipher{}
	for _, other := range m.Core.AllCiphers() {
		byID[other.ID] = other
	}
	resolvePrivate := func() (string, bool) {
		return state.ResolveGPGPrivateKey(c, byID)
	}
	fail := func(err error) {
		m.updateGPGOp(func(o *gpgOpState) {
			o.errText = err.Error()
			o.output = ""
			o.signer = ""
		})
	}
	switch op.op {
	case "sign":
		priv, ok := resolvePrivate()
		if !ok {
			fail(errGPGNoPrivateKey)
			return
		}
		out, err := pgp.SignMessage(priv, "", []byte(op.input), op.textMode)
		if err != nil {
			fail(err)
			return
		}
		m.updateGPGOp(func(o *gpgOpState) { o.output, o.errText = out, "" })
	case "verify":
		fpr, err := pgp.VerifySignature(pub, []byte(op.input), []byte(op.input2), op.textMode)
		if err != nil {
			fail(err)
			return
		}
		m.updateGPGOp(func(o *gpgOpState) {
			o.signer = fpr
			o.output = locales.GpgOpValid(m.Scope)
			o.errText = ""
		})
	case "encrypt":
		out, err := pgp.EncryptMessage(pub, nil, []byte(op.input), "", "")
		if err != nil {
			fail(err)
			return
		}
		m.updateGPGOp(func(o *gpgOpState) { o.output, o.errText = out, "" })
	case "decrypt":
		priv, ok := resolvePrivate()
		if !ok {
			fail(errGPGNoPrivateKey)
			return
		}
		plain, signer, err := pgp.DecryptMessage(priv, "", []byte(op.input))
		if err != nil {
			fail(err)
			return
		}
		m.updateGPGOp(func(o *gpgOpState) {
			o.output, o.signer, o.errText = string(plain), signer, ""
		})
	}
}

var errGPGNoPrivateKey = gpgOpError("pgpagent: no unlocked private key for this item")

type gpgOpError string

func (e gpgOpError) Error() string { return string(e) }

func gpgOpsDialog(cx *core.Scope, m *AppModel) core.Node {
	return core.Dynamic(func(cx *core.Scope) core.Node {
		op := m.gpgOp.Get()
		if op == nil {
			return nil
		}
		title := locales.GpgSignAction(cx)
		runLabel := locales.GpgOpRunSign(cx)
		switch op.op {
		case "verify":
			title, runLabel = locales.GpgVerifyAction(cx), locales.GpgOpRunVerify(cx)
		case "encrypt":
			title, runLabel = locales.GpgEncryptAction(cx), locales.GpgOpRunEncrypt(cx)
		case "decrypt":
			title, runLabel = locales.GpgDecryptAction(cx), locales.GpgOpRunDecrypt(cx)
		}
		closeDialog := func() { m.gpgOp.Set(nil) }
		textInput := func(testID string, get func(*gpgOpState) string, set func(*gpgOpState, string)) core.Node {
			return ui.Input{
				TestID:    testID,
				Multiline: true,
				Class:     "font-mono",
				Style:     core.Style{MinHeight: core.Pt(90)},
				Value: func() string {
					if o := m.gpgOp.Get(); o != nil {
						return get(o)
					}
					return ""
				},
				OnChange: func(v string) { m.updateGPGOp(func(o *gpgOpState) { set(o, v) }) },
			}
		}
		children := []core.Node{
			core.Text{Class: "text-[12px] text-gv-fg2", Content: locales.GpgOpMessageLabel(cx)},
			textInput("gpg-op-input",
				func(o *gpgOpState) string { return o.input },
				func(o *gpgOpState, v string) { o.input = v }),
		}
		if op.op == "verify" {
			children = append(children,
				core.Text{Class: "text-[12px] text-gv-fg2", Content: locales.GpgOpSignatureLabel(cx)},
				textInput("gpg-op-signature",
					func(o *gpgOpState) string { return o.input2 },
					func(o *gpgOpState, v string) { o.input2 = v }),
			)
		}
		if op.op == "sign" || op.op == "verify" {
			children = append(children, core.View{Class: "flex-row items-center gap-2", Children: []core.Node{
				ui.Switch{
					TestID:  "gpg-op-textmode",
					Label:   locales.GpgOpTextMode(cx),
					Checked: func() bool { o := m.gpgOp.Get(); return o != nil && o.textMode },
					OnChange: func(on bool) {
						m.updateGPGOp(func(o *gpgOpState) { o.textMode = on })
					},
				},
				core.Text{Class: "text-[12px] text-gv-fg2", Content: locales.GpgOpTextMode(cx)},
			}})
		}
		children = append(children, ui.Button{
			TestID:  "gpg-op-run",
			Text:    runLabel,
			Variant: ui.ButtonPrimary,
			OnPress: func() { m.runGPGOp() },
		})
		if op.errText != "" {
			children = append(children, core.Text{
				TestID:  "gpg-op-error",
				Class:   "text-[12px] text-gv-danger",
				Content: op.errText,
			})
		}
		if op.signer != "" {
			children = append(children, core.Text{
				TestID:  "gpg-op-signer",
				Class:   "text-[12px] text-gv-fg2",
				Content: locales.GpgOpSigner(cx) + ": " + groupFingerprint(op.signer),
			})
		}
		if op.output != "" {
			children = append(children,
				core.Text{Class: "text-[12px] text-gv-fg2", Content: locales.GpgOpOutputLabel(cx)},
				core.Text{
					TestID:     "gpg-op-output",
					Class:      "text-[12px] font-mono text-gv-fg",
					Selectable: core.SelectableOn,
					Content:    op.output,
				},
			)
		}
		return ui.Dialog{
			TestID: "gpg-ops-dialog",
			Open:   func() bool { return true },
			Title:  title,
			OnOpenChange: func(open bool, _ base.Reason) {
				if !open {
					closeDialog()
				}
			},
			Children: children,
			Footer: []core.Node{
				ui.Button{
					TestID:  "gpg-op-close",
					Text:    locales.Close(cx),
					Variant: ui.ButtonSecondary,
					OnPress: closeDialog,
				},
			},
		}
	})
}
