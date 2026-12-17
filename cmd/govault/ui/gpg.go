package ui

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/pgp"
	"github.com/txchen/govault/internal/vaultcore/state"
)

// gpgEditorFields is the GPG Key section of the item editor (editor.go):
// paste a key or generate one, and see what the key holds.
func gpgEditorFields(cx *core.Scope, m *AppModel) core.Node {
	armorInput := func(testID, placeholder string, get func(*EditDraft) string, set func(*EditDraft, string)) core.Node {
		return ui.Input{
			Disabled:    m.EditBusy.Get,
			TestID:      testID,
			Placeholder: placeholder,
			Multiline:   true,
			Class:       "font-mono",
			Style:       core.Style{MinHeight: core.Pt(120)},
			Value: func() string {
				if d := m.EditDraft.Get(); d != nil {
					return get(d)
				}
				return ""
			},
			OnChange: func(v string) { m.MutateDraft(func(d *EditDraft) { set(d, v) }) },
		}
	}
	return section(locales.TypeGpgKey(cx), card(
		formRow(locales.Name(cx), draftInput(m, "editor-gpg-uid-name", "", func(d *EditDraft) string { return d.PGPName }, func(d *EditDraft, v string) { d.PGPName = v })),
		formRow(locales.Email(cx), draftInput(m, "editor-gpg-uid-email", "", func(d *EditDraft) string { return d.PGPEmail }, func(d *EditDraft, v string) { d.PGPEmail = v })),
		formRow(locales.GpgAlgorithm(cx), ui.Select[string]{
			Disabled: m.EditBusy.Get,
			TestID:   "editor-gpg-algorithm",
			Style:    core.Style{Width: core.Pt(180)},
			Options: []ui.Option[string]{
				{Value: "ed25519", Label: locales.GpgAlgoEd25519(cx)},
				{Value: "rsa2048", Label: locales.GpgAlgoRsa2048(cx)},
				{Value: "rsa3072", Label: locales.GpgAlgoRsa3072(cx)},
				{Value: "rsa4096", Label: locales.GpgAlgoRsa4096(cx)},
				{Value: "ecdsa256", Label: locales.GpgAlgoEcdsa256(cx)},
				{Value: "ecdsa384", Label: locales.GpgAlgoEcdsa384(cx)},
				{Value: "ecdsa521", Label: locales.GpgAlgoEcdsa521(cx)},
			},
			Value: func() string {
				if d := m.EditDraft.Get(); d != nil && d.PGPAlgo != "" {
					return d.PGPAlgo
				}
				return "ed25519"
			},
			OnChange: func(v string) { m.MutateDraft(func(d *EditDraft) { d.PGPAlgo = v }) },
		}),
		formRow(locales.SshKeyPassphrase(cx), flexed(ui.Input{
			Disabled:    m.EditBusy.Get,
			TestID:      "editor-gpg-passphrase",
			Placeholder: locales.SshKeyPassphrasePlaceholder(cx),
			Masked:      true,
			OnBlur:      settleSecureInput,
			Value: func() string {
				if d := m.EditDraft.Get(); d != nil {
					return d.PGPPassphrase
				}
				return ""
			},
			OnChange: func(v string) { m.MutateDraft(func(d *EditDraft) { d.PGPPassphrase = v }) },
		})),
		formRow(locales.GpgExpiry(cx), ui.Select[string]{
			Disabled: m.EditBusy.Get,
			TestID:   "editor-gpg-expiry",
			Style:    core.Style{Width: core.Pt(180)},
			Options: []ui.Option[string]{
				{Value: "1y", Label: locales.GpgExpiry1Year(cx)},
				{Value: "2y", Label: locales.GpgExpiry2Years(cx)},
				{Value: "5y", Label: locales.GpgExpiry5Years(cx)},
				{Value: "never", Label: locales.Never(cx)},
				{Value: "custom", Label: locales.GpgExpiryCustom(cx)},
			},
			Value: func() string {
				if d := m.EditDraft.Get(); d != nil && d.PGPExpiry != "" {
					return d.PGPExpiry
				}
				return "5y"
			},
			OnChange: func(v string) { m.MutateDraft(func(d *EditDraft) { d.PGPExpiry = v }) },
		}),
		core.Show{
			When: func() bool {
				d := m.EditDraft.Get()
				return d != nil && d.PGPExpiry == "custom"
			},
			Then: func(cx *core.Scope) core.Node {
				return formRow(locales.GpgExpiryDateLabel(cx), draftInput(m, "editor-gpg-expiry-date", "2030-01-01",
					func(d *EditDraft) string { return d.PGPExpiryDate },
					func(d *EditDraft, v string) { d.PGPExpiryDate = v }))
			},
		},
		core.Show{
			When: func() bool {
				d := m.EditDraft.Get()
				return d != nil && strings.TrimSpace(d.PGPPrivate) != ""
			},
			Then: func(cx *core.Scope) core.Node {
				dateInput := func(testID string, get func(*EditDraft) string, set func(*EditDraft, string)) core.Node {
					return ui.Input{
						Disabled:    m.EditBusy.Get,
						TestID:      testID,
						Placeholder: "2030-01-01",
						Style:       core.Style{Width: core.Pt(120)},
						Value: func() string {
							if d := m.EditDraft.Get(); d != nil {
								return get(d)
							}
							return ""
						},
						OnChange: func(v string) { m.MutateDraft(func(d *EditDraft) { set(d, v) }) },
					}
				}
				buttons := func(nodes ...core.Node) core.Node {
					children := []core.Node{}
					children = append(children, nodes...)
					return core.View{Class: "flex-row items-center gap-2 flex-1", Children: children}
				}
				return core.View{Children: []core.Node{
					formRow(locales.GpgSetExpiryLabel(cx), buttons(
						dateInput("editor-gpg-new-expiry",
							func(d *EditDraft) string { return d.PGPNewExpiry },
							func(d *EditDraft, v string) { d.PGPNewExpiry = v }),
						ui.Button{
							Disabled: m.EditBusy.Get,
							TestID:   "editor-gpg-set-expiry",
							Text:     locales.GpgSetExpiryButton(cx),
							Variant:  ui.ButtonSecondary,
							OnPress:  func() { m.setGPGExpiry() },
						},
					)),
					formRow(locales.GpgSetPassphraseLabel(cx), buttons(
						flexed(ui.Input{
							Disabled:    m.EditBusy.Get,
							TestID:      "editor-gpg-new-passphrase",
							Placeholder: locales.SshKeyPassphrasePlaceholder(cx),
							Masked:      true,
							OnBlur:      settleSecureInput,
							Value: func() string {
								if d := m.EditDraft.Get(); d != nil {
									return d.PGPNewPassphrase
								}
								return ""
							},
							OnChange: func(v string) { m.MutateDraft(func(d *EditDraft) { d.PGPNewPassphrase = v }) },
						}),
						ui.Button{
							Disabled: m.EditBusy.Get,
							TestID:   "editor-gpg-set-passphrase",
							Text:     locales.GpgSetPassphraseButton(cx),
							Variant:  ui.ButtonSecondary,
							OnPress:  func() { m.setGPGPassphrase() },
						},
					)),
					formRow(locales.GpgAddSubkey(cx), buttons(
						ui.Select[string]{
							Disabled: m.EditBusy.Get,
							TestID:   "editor-gpg-subkey-kind",
							Style:    core.Style{Width: core.Pt(150)},
							Options: []ui.Option[string]{
								{Value: "sign", Label: locales.GpgSubkeyKindSign(cx)},
								{Value: "encrypt", Label: locales.GpgSubkeyKindEncrypt(cx)},
								{Value: "auth", Label: locales.GpgSubkeyKindAuth(cx)},
							},
							Value: func() string {
								if d := m.EditDraft.Get(); d != nil && d.PGPSubkeyKind != "" {
									return d.PGPSubkeyKind
								}
								return "encrypt"
							},
							OnChange: func(v string) { m.MutateDraft(func(d *EditDraft) { d.PGPSubkeyKind = v }) },
						},
						ui.Button{
							Disabled: m.EditBusy.Get,
							TestID:   "editor-gpg-add-subkey",
							Text:     locales.GpgAddSubkey(cx),
							Variant:  ui.ButtonSecondary,
							OnPress:  func() { m.addGPGSubkey() },
						},
						ui.Button{
							Disabled: m.EditBusy.Get,
							TestID:   "editor-gpg-add-uid",
							Text:     locales.GpgAddUserId(cx),
							Variant:  ui.ButtonSecondary,
							OnPress:  func() { m.addGPGUserID() },
						},
					)),
					formRow(locales.GpgSubkeyIndexLabel(cx), buttons(
						ui.Input{
							Disabled:    m.EditBusy.Get,
							TestID:      "editor-gpg-subkey-index",
							Placeholder: "1",
							Style:       core.Style{Width: core.Pt(56)},
							Value: func() string {
								if d := m.EditDraft.Get(); d != nil {
									return d.PGPSubkeyIndex
								}
								return ""
							},
							OnChange: func(v string) { m.MutateDraft(func(d *EditDraft) { d.PGPSubkeyIndex = v }) },
						},
						dateInput("editor-gpg-subkey-expiry",
							func(d *EditDraft) string { return d.PGPSubkeyExpiryDate },
							func(d *EditDraft, v string) { d.PGPSubkeyExpiryDate = v }),
						ui.Button{
							Disabled: m.EditBusy.Get,
							TestID:   "editor-gpg-set-subkey-expiry",
							Text:     locales.GpgSubkeyExpiryButton(cx),
							Variant:  ui.ButtonSecondary,
							OnPress:  func() { m.setGPGSubkeyExpiry() },
						},
						ui.Button{
							Disabled: m.EditBusy.Get,
							TestID:   "editor-gpg-rotate-subkey",
							Text:     locales.GpgRotateSubkeyButton(cx),
							Variant:  ui.ButtonSecondary,
							OnPress:  func() { m.rotateGPGSubkey() },
						},
					)),
					formRow(locales.GpgRevokedCertLabel(cx), buttons(
						ui.Button{
							Disabled: m.EditBusy.Get,
							TestID:   "editor-gpg-revoke",
							Text:     locales.GpgRevokeButton(cx),
							Variant:  ui.ButtonSecondary,
							OnPress:  func() { m.revokeGPGKey() },
						},
					)),
					core.Show{
						When: func() bool {
							d := m.EditDraft.Get()
							return d != nil && strings.TrimSpace(d.PGPRevCert) != ""
						},
						Then: func(cx *core.Scope) core.Node {
							return formRow(locales.GpgRevokedCertLabel(cx), flexed(ui.Input{
								Disabled:  m.EditBusy.Get,
								TestID:    "editor-gpg-revcert",
								Multiline: true,
								Class:     "font-mono",
								Style:     core.Style{MinHeight: core.Pt(100)},
								Value: func() string {
									if d := m.EditDraft.Get(); d != nil {
										return d.PGPRevCert
									}
									return ""
								},
								OnChange: func(v string) { m.MutateDraft(func(d *EditDraft) { d.PGPRevCert = v }) },
							}))
						},
					},
				}}
			},
		},
		core.View{
			Class: "flex-row items-center justify-end px-4 py-2",
			Children: []core.Node{
				ui.Button{
					Disabled: m.EditBusy.Get,
					TestID:   "editor-gpg-generate",
					Text:     locales.GenerateGpgKey(cx),
					Variant:  ui.ButtonSecondary,
					OnPress:  func() { m.generateGPGKey() },
				},
			},
		},
		formRow(locales.PrivateKey(cx), flexed(armorInput("editor-gpg-private", "-----BEGIN PGP PRIVATE KEY BLOCK-----",
			func(d *EditDraft) string { return d.PGPPrivate },
			func(d *EditDraft, v string) { d.PGPPrivate = v }))),
		formRow(locales.PublicKey(cx), flexed(armorInput("editor-gpg-public", "-----BEGIN PGP PUBLIC KEY BLOCK-----",
			func(d *EditDraft) string { return d.PGPPublic },
			func(d *EditDraft, v string) { d.PGPPublic = v }))),
		core.Dynamic(func(cx *core.Scope) core.Node {
			d := m.EditDraft.Get()
			if d == nil {
				return nil
			}
			armor := strings.TrimSpace(d.PGPPrivate)
			if armor == "" {
				armor = strings.TrimSpace(d.PGPPublic)
			}
			if armor == "" {
				return nil
			}
			info, _, err := pgp.ParseArmor(armor)
			if err != nil {
				return core.Text{TestID: "editor-gpg-error", Class: "px-4 py-2 text-[12px] text-gv-danger", Content: locales.GpgKeyInvalid(cx)}
			}
			rows := []core.Node{
				gpgInfoRow(cx, locales.Fingerprint(cx), info.Fingerprint),
				gpgInfoRow(cx, locales.GpgUserIds(cx), strings.Join(info.UserIDs, ", ")),
				gpgInfoRow(cx, locales.GpgCreated(cx), info.Created.Format("2006-01-02")),
				gpgInfoRow(cx, locales.GpgExpires(cx), gpgExpiryText(cx, info.Expires)),
				gpgInfoRow(cx, locales.GpgAlgorithm(cx), gpgAlgorithmText(info.Algorithm, info.Bits)),
			}
			return core.View{Children: rows}
		}),
	))
}

func gpgInfoRow(cx *core.Scope, label, value string) core.Node {
	if value == "" {
		return nil
	}
	return formRow(label, core.Text{Class: "text-[12.5px] text-gv-fg flex-1", Content: value})
}

func gpgExpiryText(cx *core.Scope, expires *time.Time) string {
	if expires == nil {
		return locales.GpgNeverExpires(cx)
	}
	return expires.Format("2006-01-02")
}

func gpgAlgorithmText(algorithm string, bits int) string {
	if bits > 0 {
		return fmt.Sprintf("%s · %d bits", algorithm, bits)
	}
	return algorithm
}

// pgpGenerateExpiry resolves the editor's expiry choice to an instant.
// A non-empty second result is a localized error to show.
func (m *AppModel) pgpGenerateExpiry(d *EditDraft) (*time.Time, string) {
	switch d.PGPExpiry {
	case "never":
		return nil, ""
	case "custom":
		when, ok := parseGPGDate(d.PGPExpiryDate)
		if !ok {
			return nil, locales.GpgExpiryInvalidDate(m.Scope)
		}
		if !when.After(time.Now()) {
			return nil, locales.GpgExpiryPast(m.Scope)
		}
		return &when, ""
	case "1y":
		when := time.Now().Add(365 * 24 * time.Hour)
		return &when, ""
	case "2y":
		when := time.Now().Add(730 * 24 * time.Hour)
		return &when, ""
	default:
		when := time.Now().Add(5 * 365 * 24 * time.Hour)
		return &when, ""
	}
}

func parseGPGDate(s string) (time.Time, bool) {
	when, err := time.ParseInLocation("2006-01-02", strings.TrimSpace(s), time.UTC)
	return when, err == nil
}

// generateGPGKey fills the editor's key fields with a fresh key of the
// chosen algorithm, passphrase-protected when one is typed.
func (m *AppModel) generateGPGKey() {
	d := m.EditDraft.Get()
	if d == nil || m.EditBusy.Get() {
		return
	}
	expiresAt, errText := m.pgpGenerateExpiry(d)
	if errText != "" {
		m.EditError.Set(errText)
		return
	}
	pub, priv, info, err := pgp.GenerateWithOptions(pgp.GenerateOptions{
		Name: strings.TrimSpace(d.PGPName), Email: strings.TrimSpace(d.PGPEmail),
		ExpiresAt: expiresAt, Passphrase: d.PGPPassphrase, Algorithm: d.PGPAlgo,
	})
	if err != nil {
		m.EditError.Set(locales.GpgKeyInvalid(m.Scope) + " (" + err.Error() + ")")
		return
	}
	m.MutateDraft(func(d *EditDraft) {
		d.PGPPublic = pub
		d.PGPPrivate = priv
		if strings.TrimSpace(d.Name) == "" && len(info.UserIDs) > 0 {
			name := info.UserIDs[0]
			if i := strings.Index(name, " <"); i > 0 {
				name = name[:i]
			}
			d.Name = strings.TrimSpace(name)
		}
	})
}

// gpgManagementDraft returns the draft and its trimmed private key
// when a management action can run.
func (m *AppModel) gpgManagementDraft() (*EditDraft, string, bool) {
	d := m.EditDraft.Get()
	if d == nil || m.EditBusy.Get() || strings.TrimSpace(d.PGPPrivate) == "" {
		return nil, "", false
	}
	return d, strings.TrimSpace(d.PGPPrivate), true
}

// applyGPGResult stores a management operation's outcome in the draft,
// or shows its error.
func (m *AppModel) applyGPGResult(pub, priv string, err error, mutate func(*EditDraft)) {
	if err != nil {
		m.EditError.Set(locales.GpgChangeFailed(m.Scope) + " (" + err.Error() + ")")
		return
	}
	m.MutateDraft(func(d *EditDraft) {
		d.PGPPublic = pub
		d.PGPPrivate = priv
		if mutate != nil {
			mutate(d)
		}
	})
}

// setGPGExpiry re-signs the draft's private key with the chosen date.
func (m *AppModel) setGPGExpiry() {
	d, priv, ok := m.gpgManagementDraft()
	if !ok {
		return
	}
	when, valid := parseGPGDate(d.PGPNewExpiry)
	if !valid {
		m.EditError.Set(locales.GpgExpiryInvalidDate(m.Scope))
		return
	}
	pub, updated, err := pgp.SetExpiryWithPassphrase(priv, d.PGPPassphrase, &when)
	if err != nil {
		m.EditError.Set(locales.GpgSetExpiryFailed(m.Scope) + " (" + err.Error() + ")")
		return
	}
	m.applyGPGResult(pub, updated, nil, nil)
}

// setGPGPassphrase replaces the draft key's passphrase with the typed
// new one (empty removes protection).
func (m *AppModel) setGPGPassphrase() {
	d, priv, ok := m.gpgManagementDraft()
	if !ok {
		return
	}
	newPass := d.PGPNewPassphrase
	pub, updated, err := pgp.SetPassphrase(priv, d.PGPPassphrase, newPass)
	m.applyGPGResult(pub, updated, err, func(d *EditDraft) {
		d.PGPPassphrase = newPass
		d.PGPNewPassphrase = ""
	})
}

// addGPGSubkey adds a subkey of the chosen kind with the editor's
// generation expiry choice.
func (m *AppModel) addGPGSubkey() {
	d, priv, ok := m.gpgManagementDraft()
	if !ok {
		return
	}
	expiresAt, errText := m.pgpGenerateExpiry(d)
	if errText != "" {
		m.EditError.Set(errText)
		return
	}
	kind := d.PGPSubkeyKind
	if kind == "" {
		kind = "encrypt"
	}
	pub, updated, err := pgp.AddSubkey(priv, d.PGPPassphrase, kind, expiresAt, "")
	m.applyGPGResult(pub, updated, err, nil)
}

// addGPGUserID adds the typed name/email as a new user ID.
func (m *AppModel) addGPGUserID() {
	d, priv, ok := m.gpgManagementDraft()
	if !ok {
		return
	}
	pub, updated, err := pgp.AddUserID(priv, d.PGPPassphrase, d.PGPName, d.PGPEmail)
	m.applyGPGResult(pub, updated, err, nil)
}

// pgpSubkeyIndex parses the editor's 1-based subkey number.
func (m *AppModel) pgpSubkeyIndex(d *EditDraft) (int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(d.PGPSubkeyIndex))
	if err != nil || n < 1 {
		m.EditError.Set(locales.GpgSubkeyIndexInvalid(m.Scope))
		return 0, false
	}
	return n - 1, true
}

// setGPGSubkeyExpiry re-signs one subkey's binding signature.
func (m *AppModel) setGPGSubkeyExpiry() {
	d, priv, ok := m.gpgManagementDraft()
	if !ok {
		return
	}
	index, valid := m.pgpSubkeyIndex(d)
	if !valid {
		return
	}
	when, valid := parseGPGDate(d.PGPSubkeyExpiryDate)
	if !valid {
		m.EditError.Set(locales.GpgExpiryInvalidDate(m.Scope))
		return
	}
	pub, updated, err := pgp.SetSubkeyExpiry(priv, d.PGPPassphrase, index, &when)
	m.applyGPGResult(pub, updated, err, nil)
}

// rotateGPGSubkey revokes the chosen subkey and adds a fresh one of the
// same kind with the editor's generation expiry choice.
func (m *AppModel) rotateGPGSubkey() {
	d, priv, ok := m.gpgManagementDraft()
	if !ok {
		return
	}
	index, valid := m.pgpSubkeyIndex(d)
	if !valid {
		return
	}
	expiresAt, errText := m.pgpGenerateExpiry(d)
	if errText != "" {
		m.EditError.Set(errText)
		return
	}
	pub, updated, err := pgp.RotateSubkey(priv, d.PGPPassphrase, index, expiresAt, "")
	m.applyGPGResult(pub, updated, err, nil)
}

// revokeGPGKey revokes the primary key and keeps the revocation
// certificate in the draft for publishing with the public key.
func (m *AppModel) revokeGPGKey() {
	d, priv, ok := m.gpgManagementDraft()
	if !ok {
		return
	}
	pub, updated, cert, err := pgp.RevokeKey(priv, d.PGPPassphrase, 1, "")
	m.applyGPGResult(pub, updated, err, func(d *EditDraft) { d.PGPRevCert = cert })
}

// gpgDetailSection is the detail view's key summary for a GPG item.
func gpgDetailSection(cx *core.Scope, m *AppModel, c *state.Cipher) core.Node {
	pub, priv, _ := state.StoredGPGKeys(c)
	info, ok := state.GPGInfo(c)
	if !ok {
		return nil
	}
	var rows []core.Node
	rows = append(rows, fieldRow(locales.Fingerprint(cx), fieldOpts{
		mono:  true,
		value: staticValue(groupFingerprint(info.Fingerprint)),
		actions: []core.Node{actionIcon(cx, "detail-gpg-fingerprint-copy", locales.CopyFingerprint(cx), lucide.Copy, func() {
			m.CopyPlainValue(locales.FingerprintCopied(cx), info.Fingerprint)
		})},
	}))
	if len(info.UserIDs) > 0 {
		rows = append(rows, plainFieldRow(cx, m, locales.GpgUserIds(cx), strings.Join(info.UserIDs, ", "), false, false))
	}
	rows = append(rows, plainFieldRow(cx, m, locales.GpgCreated(cx), info.Created.Format("2006-01-02"), false, false))
	rows = append(rows, plainFieldRow(cx, m, locales.GpgExpires(cx), gpgExpiryText(cx, info.Expires), false, false))
	rows = append(rows, plainFieldRow(cx, m, locales.GpgAlgorithm(cx), gpgAlgorithmText(info.Algorithm, info.Bits), false, false))
	for i, sub := range info.Subkeys {
		rows = append(rows, fieldRow(fmt.Sprintf("%s %d", locales.GpgSubkey(cx), i+1), fieldOpts{
			mono:  true,
			value: staticValue(gpgAlgorithmText(sub.Algorithm, sub.Bits)),
		}))
		var caps []string
		if sub.CanSign {
			caps = append(caps, locales.GpgCanSign(cx))
		}
		if sub.CanEncrypt {
			caps = append(caps, locales.GpgCanEncrypt(cx))
		}
		if len(caps) > 0 {
			rows = append(rows, fieldRow("", fieldOpts{
				value: staticValue(strings.Join(caps, ", ")),
			}))
		}
		rows = append(rows, fieldRow("", fieldOpts{
			value: staticValue(gpgExpiryText(cx, sub.Expires)),
		}))
	}
	var opButtons []core.Node
	if pub != "" {
		opButtons = append(opButtons,
			ui.Button{
				TestID:  "detail-gpg-verify",
				Text:    locales.GpgVerifyAction(cx),
				Variant: ui.ButtonSecondary,
				Size:    ui.SizeSmall,
				OnPress: func() { m.openGPGOp(c, "verify") },
			},
			ui.Button{
				TestID:  "detail-gpg-encrypt",
				Text:    locales.GpgEncryptAction(cx),
				Variant: ui.ButtonSecondary,
				Size:    ui.SizeSmall,
				OnPress: func() { m.openGPGOp(c, "encrypt") },
			},
		)
	}
	if priv != "" {
		opButtons = append(opButtons,
			ui.Button{
				TestID:  "detail-gpg-sign",
				Text:    locales.GpgSignAction(cx),
				Variant: ui.ButtonSecondary,
				Size:    ui.SizeSmall,
				OnPress: func() {
					m.GateReprompt(cx, c, RepromptCopyPrivateKey, func() { m.openGPGOp(c, "sign") })
				},
			},
			ui.Button{
				TestID:  "detail-gpg-decrypt",
				Text:    locales.GpgDecryptAction(cx),
				Variant: ui.ButtonSecondary,
				Size:    ui.SizeSmall,
				OnPress: func() {
					m.GateReprompt(cx, c, RepromptCopyPrivateKey, func() { m.openGPGOp(c, "decrypt") })
				},
			},
		)
	}
	if len(opButtons) > 0 {
		rows = append(rows, formRow("", core.View{Class: "flex-row gap-2 flex-1", Children: opButtons}))
	}
	if pub != "" {
		rows = append(rows, fieldRow(locales.PublicKey(cx), fieldOpts{
			actions: []core.Node{actionIcon(cx, "detail-gpg-public-copy", locales.CopyPublicKey(cx), lucide.Copy, func() {
				m.CopyPlainValue(locales.PublicKeyCopied(cx), pub)
			})},
		}))
	}
	if priv != "" {
		rows = append(rows, fieldRow(locales.PrivateKey(cx), fieldOpts{
			actions: []core.Node{actionIcon(cx, "detail-gpg-private-copy", locales.CopyPrivateKey(cx), lucide.Copy, func() {
				m.GateReprompt(cx, c, RepromptCopyPrivateKey, func() {
					m.CopySecretValue(locales.PrivateKeyCopied(cx), priv)
				})
			})},
		}))
	}
	// Drop nil rows from empty plain fields.
	filtered := rows[:0]
	for _, r := range rows {
		if r != nil {
			filtered = append(filtered, r)
		}
	}
	return section(locales.TypeGpgKey(cx), card(filtered...))
}

func groupFingerprint(fp string) string {
	var parts []string
	for i := 0; i < len(fp); i += 4 {
		end := min(i+4, len(fp))
		parts = append(parts, fp[i:end])
	}
	return strings.Join(parts, " ")
}
