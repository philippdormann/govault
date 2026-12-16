package ui

import (
	"fmt"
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
				return formRow(locales.GpgSetExpiryLabel(cx), core.View{Class: "flex-row items-center gap-2 flex-1", Children: []core.Node{
					ui.Input{
						Disabled:    m.EditBusy.Get,
						TestID:      "editor-gpg-new-expiry",
						Placeholder: "2030-01-01",
						Style:       core.Style{Width: core.Pt(140)},
						Value: func() string {
							if d := m.EditDraft.Get(); d != nil {
								return d.PGPNewExpiry
							}
							return ""
						},
						OnChange: func(v string) { m.MutateDraft(func(d *EditDraft) { d.PGPNewExpiry = v }) },
					},
					ui.Button{
						Disabled: m.EditBusy.Get,
						TestID:   "editor-gpg-set-expiry",
						Text:     locales.GpgSetExpiryButton(cx),
						Variant:  ui.ButtonSecondary,
						OnPress:  func() { m.setGPGExpiry() },
					},
				}})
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

// generateGPGKey fills the editor's key fields with a fresh Ed25519 key.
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
	pub, priv, info, err := pgp.Generate(strings.TrimSpace(d.PGPName), strings.TrimSpace(d.PGPEmail), expiresAt)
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

// setGPGExpiry re-signs the draft's private key with the chosen date.
func (m *AppModel) setGPGExpiry() {
	d := m.EditDraft.Get()
	if d == nil || m.EditBusy.Get() || strings.TrimSpace(d.PGPPrivate) == "" {
		return
	}
	when, ok := parseGPGDate(d.PGPNewExpiry)
	if !ok {
		m.EditError.Set(locales.GpgExpiryInvalidDate(m.Scope))
		return
	}
	updated, err := pgp.SetExpiry(d.PGPPrivate, when)
	if err != nil {
		m.EditError.Set(locales.GpgSetExpiryFailed(m.Scope) + " (" + err.Error() + ")")
		return
	}
	m.MutateDraft(func(d *EditDraft) { d.PGPPrivate = updated })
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
		caps := []string{}
		if sub.CanSign {
			caps = append(caps, locales.GpgCanSign(cx))
		}
		if sub.CanEncrypt {
			caps = append(caps, locales.GpgCanEncrypt(cx))
		}
		text := gpgAlgorithmText(sub.Algorithm, sub.Bits)
		if len(caps) > 0 {
			text += " · " + strings.Join(caps, ", ")
		}
		text += " · " + gpgExpiryText(cx, sub.Expires)
		rows = append(rows, fieldRow(fmt.Sprintf("%s %d", locales.GpgSubkey(cx), i+1), fieldOpts{
			mono:  true,
			value: staticValue(text),
		}))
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
