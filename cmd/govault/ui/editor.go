package ui

import (
	"context"
	"fmt"
	"slices"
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
	"github.com/txchen/govault/internal/vaultcore/gen"
	"github.com/txchen/govault/internal/vaultcore/state"
	"github.com/txchen/govault/internal/vaultcore/totp"
)

const editorFieldHeight core.Points = 28

func EditorPaneView(cx *core.Scope, m *AppModel) core.Node {
	showPW := core.NewSignal(cx, false)
	showTOTPQR := core.NewSignal(cx, false)
	// The QR panel belongs to one editing session; closing the editor
	// hides it for the next draft.
	cx.Effect(func() {
		if m.EditDraft.Get() == nil {
			cx.Untrack(func() {
				if showTOTPQR.Get() {
					showTOTPQR.Set(false)
				}
			})
		}
	})
	draftType := core.NewMemo(cx, func() api.CipherType {
		if d := m.EditDraft.Get(); d != nil {
			return d.Type
		}
		return api.CipherTypeLogin
	})
	// Like draftType, this memo keeps the type-fields section from
	// rebuilding (and remounting its inputs) on every keystroke.
	draftGPG := core.NewMemo(cx, func() bool {
		if d := m.EditDraft.Get(); d != nil {
			return d.GPG
		}
		return false
	})

	return core.View{
		TestID: "editor-pane",
		Class:  "flex-1 bg-gv-canvas",
		Children: []core.Node{
			core.View{
				Class: "flex-row items-center gap-3 px-7 h-[60px] border-b border-gv-line",
				Children: []core.Node{
					core.Dynamic(func(cx *core.Scope) core.Node {
						name := ""
						if d := m.EditDraft.Get(); d != nil {
							name = d.Name
						}
						if name == "" {
							name = CipherTypeLabel(cx, draftType.Get())
						}
						return itemEmblem(name, draftType.Get(), "", 32)
					}),
					core.View{
						Class: "flex-1 gap-[1px]",
						Children: []core.Node{
							core.Text{
								Class: "text-[15px] font-semibold text-gv-fg",
								ContentFunc: func() string {
									d := m.EditDraft.Get()
									if d == nil {
										return ""
									}
									if d.GPG {
										if d.IsNew {
											return locales.NewGpgKey(cx)
										}
										return locales.EditGpgKey(cx)
									}
									if d.IsNew {
										return locales.NewItemOfType(cx, cipherTypeKey(d.Type))
									}
									return locales.EditItemOfType(cx, cipherTypeKey(d.Type))
								},
							},
							core.Text{
								Class: "text-[11.5px] text-gv-fg3",
								ContentFunc: func() string {
									if m.EditDirty.Get() {
										return locales.UnsavedChanges(cx)
									}
									return locales.NoChanges(cx)
								},
							},
						},
					},
					ui.Button{
						TestID:   "editor-cancel",
						Text:     locales.Cancel(cx),
						Variant:  ui.ButtonSecondary,
						Disabled: m.EditBusy.Get,
						OnPress:  func() { m.CancelEdit(cx) },
					},
					ui.Button{
						TestID:  "editor-save",
						Text:    locales.Save(cx),
						Variant: ui.ButtonPrimary,
						Busy:    m.EditBusy.Get,
						OnPress: func() { m.SaveDraft(cx) },
					},
				},
			},
			core.Scroll{
				Class: "flex-1",
				Children: []core.Node{
					core.View{
						Class: "w-full max-w-[680px] self-center px-7 pt-5 pb-10 gap-5",
						Children: []core.Node{
							core.Show{
								When: func() bool { return m.EditError.Get() != "" },
								Then: func(cx *core.Scope) core.Node { return errorBanner("editor-error", m.EditError.Get) },
							},
							section(locales.ItemSection(cx), core.Dynamic(func(cx *core.Scope) core.Node {
								var rows []core.Node
								if d := m.EditDraft.GetUntracked(); d != nil && d.IsNew {
									rows = append(rows, formRow(locales.Type(cx), ui.Select[string]{
										Disabled: m.EditBusy.Get,
										TestID:   "editor-type",
										Style:    core.Style{Width: core.Pt(180)},
										Options: []ui.Option[string]{
											{Value: "1", Label: locales.TypeLogin(cx)},
											{Value: "2", Label: locales.TypeSecureNote(cx)},
											{Value: "gpg", Label: locales.TypeGpgKey(cx)},
											{Value: "3", Label: locales.TypeCard(cx)},
											{Value: "4", Label: locales.TypeIdentity(cx)},
											{Value: "5", Label: locales.TypeSSHKey(cx)},
											{Value: "6", Label: locales.TypeBankAccount(cx)},
											{Value: "7", Label: locales.TypeDriversLicense(cx)},
											{Value: "8", Label: locales.TypePassport(cx)},
										},
										Value: func() string {
											if draftGPG.Get() {
												return "gpg"
											}
											return fmt.Sprint(int(draftType.Get()))
										},
										OnChange: func(v string) {
											m.MutateDraft(func(d *EditDraft) {
												if v == "gpg" {
													d.Type = api.CipherTypeSecureNote
													d.GPG = true
													if d.PGPExpiry == "" {
														d.PGPExpiry = "5y"
													}
													return
												}
												n, _ := strconv.Atoi(v)
												d.Type = api.CipherType(n)
												d.GPG = false
											})
										},
									}))
								}
								rows = append(rows,
									formRow(locales.Name(cx), draftInput(m, "editor-name", locales.Required(cx), func(d *EditDraft) string { return d.Name }, func(d *EditDraft, v string) { d.Name = v })),
									formRow(locales.Folder(cx), core.Dynamic(func(cx *core.Scope) core.Node {
										opts := []ui.Option[string]{{Value: "", Label: locales.NoFolder(cx)}}
										for _, f := range m.Folders.Get() {
											opts = append(opts, ui.Option[string]{Value: f.ID, Label: f.Name})
										}
										return ui.Select[string]{
											Disabled: m.EditBusy.Get,
											TestID:   "editor-folder",
											Style:    core.Style{Width: core.Pt(180)},
											Options:  opts,
											Value: func() string {
												if d := m.EditDraft.Get(); d != nil {
													return d.FolderID
												}
												return ""
											},
											OnChange: func(v string) { m.MutateDraft(func(d *EditDraft) { d.FolderID = v }) },
										}
									})),
								)
								rows = append(rows, ownerAndCollectionsRows(cx, m)...)
								rows = append(rows,
									favoriteRow(m),
									switchRow(locales.MasterPasswordReprompt(cx), "editor-reprompt", func(d *EditDraft) bool { return d.Reprompt }, func(d *EditDraft, v bool) { d.Reprompt = v }, m),
								)
								return card(rows...)
							})),
							core.Dynamic(func(cx *core.Scope) core.Node {
								if draftGPG.Get() {
									return gpgEditorFields(cx, m)
								}
								switch draftType.Get() {
								case api.CipherTypeLogin:
									return editorLoginFields(cx, m, showPW, showTOTPQR)
								case api.CipherTypeCard:
									return editorCardFields(m)
								case api.CipherTypeIdentity:
									return editorIdentityFields(m)
								case api.CipherTypeSSHKey:
									return editorSSHKeyFields(m)
								case api.CipherTypeBankAccount:
									return editorBankAccountFields(m)
								case api.CipherTypeDriversLicense:
									return editorDriversLicenseFields(m)
								case api.CipherTypePassport:
									return editorPassportFields(m)
								default:
									return nil
								}
							}),
							editorCustomFieldsSection(cx, m),
							section(locales.Notes(cx), card(core.View{
								Class: "p-2",
								Children: []core.Node{
									ui.Input{
										Disabled:    m.EditBusy.Get,
										TestID:      "editor-notes",
										Placeholder: locales.AddNote(cx),
										Multiline:   true,
										Style:       core.Style{MinHeight: core.Pt(96), BorderWidth: 0, Background: core.Transparent},
										Value: func() string {
											if d := m.EditDraft.Get(); d != nil {
												return d.Notes
											}
											return ""
										},
										OnChange: func(v string) { m.MutateDraft(func(d *EditDraft) { d.Notes = v }) },
									},
								},
							})),
						},
					},
				},
			},
		},
	}
}

func formRow(label string, control core.Node) core.Node {
	return core.View{
		Class: "flex-row items-center gap-3 px-4 py-2 min-h-[44px]",
		Children: []core.Node{
			core.Text{Class: "w-[112px] text-[12.5px] text-gv-fg2", Content: label},
			core.View{Class: "flex-1 flex-row items-center gap-2", Children: []core.Node{control}},
		},
	}
}

// ownerAndCollectionsRows is the editor's Owner choice and, for an
// organization owner, its collections. A new or personal item may be
// handed to an organization (saving then shares it into the checked
// collections); an organization item's owner is fixed, and only its
// collections change. With no organizations, or a personal owner, there
// is nothing to show.
func ownerAndCollectionsRows(cx *core.Scope, m *AppModel) []core.Node {
	return []core.Node{core.Dynamic(func(cx *core.Scope) core.Node {
		d := m.EditDraft.Get()
		if d == nil {
			return nil
		}
		sourceOrg := ""
		if d.Source != nil && d.Source.OrganizationID != nil {
			sourceOrg = *d.Source.OrganizationID
		}
		orgs := m.Organizations.Get()
		var rows []core.Node
		if sourceOrg == "" && len(orgs) > 0 {
			opts := []ui.Option[string]{{Value: "", Label: locales.MyVault(cx)}}
			for _, org := range orgs {
				opts = append(opts, ui.Option[string]{Value: org.ID, Label: org.Name})
			}
			rows = append(rows, formRow(locales.Owner(cx), ui.Select[string]{
				TestID:   "editor-owner",
				Disabled: m.EditBusy.Get,
				Style:    core.Style{Width: core.Pt(180)},
				Options:  opts,
				Value: func() string {
					if cur := m.EditDraft.Get(); cur != nil {
						return cur.OrganizationID
					}
					return ""
				},
				OnChange: func(v string) {
					m.MutateDraft(func(d *EditDraft) {
						d.OrganizationID = v
						d.CollectionIDs = nil
					})
				},
			}))
		} else if sourceOrg != "" {
			rows = append(rows, formRow(locales.Owner(cx), core.Text{
				TestID:  "editor-owner-name",
				Class:   "text-[13px] text-gv-fg",
				Content: m.OrganizationName(d.Source.OrganizationID),
			}))
		}
		orgID := d.OrganizationID
		if orgID == "" {
			if len(rows) == 0 {
				return nil
			}
			return core.View{Children: rows}
		}
		var checks []core.Node
		for _, col := range m.Collections.Get() {
			if col.OrganizationID != orgID {
				continue
			}
			colID := col.ID
			checks = append(checks, ui.Checkbox{
				TestID:   "editor-collection",
				Text:     col.Name,
				Disabled: m.EditBusy.Get,
				Checked: func() bool {
					cur := m.EditDraft.Get()
					return cur != nil && slices.Contains(cur.CollectionIDs, colID)
				},
				OnChange: func(on bool) {
					m.MutateDraft(func(d *EditDraft) {
						if on {
							if !slices.Contains(d.CollectionIDs, colID) {
								d.CollectionIDs = append(d.CollectionIDs, colID)
							}
						} else {
							d.CollectionIDs = slices.DeleteFunc(d.CollectionIDs, func(x string) bool { return x == colID })
						}
					})
				},
			})
		}
		if len(checks) > 0 {
			rows = append(rows, formRow(locales.Collections(cx), core.View{Class: "gap-1", Children: checks}))
		}
		if len(rows) == 0 {
			return nil
		}
		return core.View{Children: rows}
	})}
}

// favoriteRow is the editor's Favorite switch. An archived item keeps its
// favorite once the account can no longer archive, as Bitwarden does.
func favoriteRow(m *AppModel) core.Node {
	return core.View{
		Class: "flex-row items-center gap-3 px-4 py-2 min-h-[44px]",
		Children: []core.Node{
			core.Text{Class: "flex-1 text-[13px] text-gv-fg", Content: locales.Favorite(m.Scope)},
			ui.Switch{
				Disabled: func() bool {
					d := m.EditDraft.Get()
					return m.EditBusy.Get() || d == nil || !m.CanFavorite(d.Source)
				},
				TestID: "editor-favorite",
				Label:  locales.Favorite(m.Scope),
				Checked: func() bool {
					d := m.EditDraft.Get()
					return d != nil && d.Favorite
				},
				OnChange: func(v bool) { m.MutateDraft(func(d *EditDraft) { d.Favorite = v }) },
			},
		},
	}
}

func switchRow(label, testID string, get func(*EditDraft) bool, set func(*EditDraft, bool), m *AppModel) core.Node {
	return core.View{
		Class: "flex-row items-center gap-3 px-4 py-2 min-h-[44px]",
		Children: []core.Node{
			core.Text{Class: "flex-1 text-[13px] text-gv-fg", Content: label},
			ui.Switch{
				Disabled: m.EditBusy.Get,
				TestID:   testID,
				Label:    label,
				Checked: func() bool {
					d := m.EditDraft.Get()
					return d != nil && get(d)
				},
				OnChange: func(v bool) { m.MutateDraft(func(d *EditDraft) { set(d, v) }) },
			},
		},
	}
}

func flexed(n core.Node) core.Node {
	return core.View{Class: "flex-1", Children: []core.Node{n}}
}

func draftCount(cx *core.Scope, m *AppModel, n func(*EditDraft) int) *core.Memo[int] {
	return core.NewMemo(cx, func() int {
		if d := m.EditDraft.Get(); d != nil {
			return n(d)
		}
		return 0
	})
}

func editorLoginFields(cx *core.Scope, m *AppModel, showPW *core.Signal[bool], showQR *core.Signal[bool]) core.Node {
	uriCount := draftCount(cx, m, func(d *EditDraft) int { return len(d.URIs) })
	// The QR panel's live code follows a one-second tick while it is open.
	tick := core.NewSignal(cx, time.Now().Unix())
	cx.Effect(func() {
		if !showQR.Get() {
			return
		}
		var schedule func()
		schedule = func() {
			time.AfterFunc(time.Second, func() {
				cx.Post(func() {
					tick.Set(time.Now().Unix())
					if showQR.GetUntracked() {
						schedule()
					}
				})
			})
		}
		schedule()
	})
	// The panel computes its QR code and live code from the draft on each
	// render (a draft edit or the tick above), like the inputs' values.
	qrAndCode := func() (string, string) {
		d := m.EditDraft.Get()
		at := tick.Get()
		if d == nil {
			return "", ""
		}
		var png, code string
		if uri, err := totp.ProvisioningURI(d.TOTP, d.Name, d.Username); err == nil {
			png = string(totpQRCodePNG(uri))
		}
		if cfg, err := totp.ParseTOTP(d.TOTP); err == nil {
			if c, _, _, err := totp.Generate(cfg, time.Unix(at, 0)); err == nil {
				code = FormatTOTPCode(c)
			}
		}
		return png, code
	}
	return core.View{
		Class: "gap-5",
		Children: []core.Node{
			section(locales.Credentials(cx), card(
				formRow(locales.Username(cx), flexed(usernameField(cx, m))),
				formRow(locales.Password(cx), flexed(passwordField(cx, base.Input{
					Disabled:      m.EditBusy.Get,
					TestID:        "editor-password",
					Placeholder:   locales.Password(cx),
					NoAutoCorrect: true,
					Class:         "font-mono",
					Value: func() string {
						if d := m.EditDraft.Get(); d != nil {
							return d.Password
						}
						return ""
					},
					OnChange: func(v string) { m.MutateDraft(func(d *EditDraft) { d.Password = v }) },
				}, editorFieldHeight, showPW, "editor-toggle-pw", ui.Button{
					Disabled: m.EditBusy.Get,
					TestID:   "editor-generate-pw",
					Icon:     lucide.WandSparkles,
					Label:    locales.GeneratePassword(cx),
					Variant:  ui.ButtonGhost,
					Side:     editorFieldHeight - 8,
					IconSize: 13,
					Tint:     func() core.Color { return themeColor(cx, "gv-accent") },
					OnPress:  m.OpenPasswordGenerator,
				}))),
				formRow(locales.AuthenticatorKey(cx), core.View{
					Class: "flex-1 flex-row items-center gap-2",
					Children: []core.Node{
						flexed(sizedInput(base.Input{
							Disabled:      m.EditBusy.Get,
							TestID:        "editor-totp",
							Class:         "font-mono",
							Placeholder:   locales.AuthenticatorKeyPlaceholder(cx),
							NoAutoCorrect: true,
							Value: func() string {
								if d := m.EditDraft.Get(); d != nil {
									return d.TOTP
								}
								return ""
							},
							OnChange: func(v string) { m.MutateDraft(func(d *EditDraft) { d.TOTP = v }) },
						}, editorFieldHeight)),
						ui.Button{
							Disabled: m.EditBusy.Get,
							TestID:   "editor-totp-qr-toggle",
							Icon:     lucide.QrCode,
							LabelFunc: func() string {
								if showQR.Get() {
									return locales.HideTotpQR(cx)
								}
								return locales.ShowTotpQR(cx)
							},
							Variant:  ui.ButtonGhost,
							Side:     editorFieldHeight - 8,
							IconSize: 13,
							Tint:     func() core.Color { return themeColor(cx, "gv-accent") },
							OnPress:  func() { showQR.Set(!showQR.GetUntracked()) },
						},
					},
				}),
			)),
			core.Show{
				When: func() bool { return showQR.Get() },
				Then: func(cx *core.Scope) core.Node {
					return core.View{
						TestID: "editor-totp-qr",
						Class:  "items-center gap-2 px-4 pb-1",
						Children: []core.Node{
							core.Show{
								When: func() bool { png, _ := qrAndCode(); return png != "" },
								Then: func(cx *core.Scope) core.Node {
									return core.View{
										Class: "items-center gap-2",
										Children: []core.Node{
											core.View{
												Class: "p-2 bg-white rounded-[8px] border border-gv-line",
												Children: []core.Node{
													core.Image{
														SourceFunc: func() core.ImageSource {
															png, _ := qrAndCode()
															return core.ImageSource{Data: []byte(png)}
														},
														ResizeMode:   core.Contain,
														FadeDuration: time.Millisecond,
														LabelFunc:    func() string { return locales.TotpQRHint(cx) },
														Style:        core.Style{Width: core.Pt(176), Height: core.Pt(176)},
													},
												},
											},
											core.Text{Class: "text-[11.5px] text-gv-fg2 text-center", Content: locales.TotpQRHint(cx)},
										},
									}
								},
							},
							core.Show{
								When: func() bool { _, code := qrAndCode(); return code != "" },
								Then: func(cx *core.Scope) core.Node {
									return core.View{
										Class: "items-center gap-[2px] pt-1",
										Children: []core.Node{
											core.Text{Class: "text-[11.5px] font-medium text-gv-fg2", Content: locales.VerificationCode(cx)},
											core.Text{
												TestID:      "editor-totp-code",
												Class:       "text-[22px] font-mono font-semibold tracking-[1px] text-gv-accent tabular-nums",
												ContentFunc: func() string { _, code := qrAndCode(); return code },
											},
										},
									}
								},
							},
							core.Show{
								When: func() bool { png, code := qrAndCode(); return png == "" && code == "" },
								Then: func(cx *core.Scope) core.Node {
									return core.Text{Class: "text-[12px] text-gv-fg2 text-center", Content: locales.EditorTotpQRHint(cx)}
								},
							},
						},
					}
				},
			},
			core.Show{
				When: func() bool { return hasDraftPasskeys(m) },
				Then: func(cx *core.Scope) core.Node { return editorPasskeyRows(cx, m) },
			},
			section(locales.Websites(cx), core.Dynamic(func(cx *core.Scope) core.Node {
				n := uriCount.Get()
				rows := make([]core.Node, 0, n+1)
				for i := range n {
					idx := i
					rows = append(rows, core.View{
						Class: "flex-row items-center gap-2 pl-4 pr-2 py-2",
						Children: []core.Node{
							icon(lucide.Globe(), 14, "text-gv-fg3"),
							flexed(sizedInput(base.Input{
								Disabled:      m.EditBusy.Get,
								TestID:        fmt.Sprintf("editor-uri-%d", idx),
								Placeholder:   "https://example.com",
								NoAutoCorrect: true,
								Value: func() string {
									cur := m.EditDraft.Get()
									if cur == nil || idx >= len(cur.URIs) {
										return ""
									}
									return cur.URIs[idx].URI
								},
								OnChange: func(v string) {
									m.MutateDraft(func(d *EditDraft) {
										if idx < len(d.URIs) {
											d.URIs[idx].URI = v
										}
									})
								},
							}, editorFieldHeight)),
							editorURIMatch(cx, m, idx),
							removeButton(cx, m, locales.RemoveWebsite(cx), func() {
								m.MutateDraft(func(d *EditDraft) {
									if idx < len(d.URIs) {
										d.URIs = append(d.URIs[:idx], d.URIs[idx+1:]...)
									}
								})
							}),
						},
					})
				}
				rows = append(rows, addRow(m, "editor-add-uri", locales.AddWebsite(cx), func() {
					m.MutateDraft(func(d *EditDraft) { d.URIs = append(d.URIs, EditURIDraft{}) })
				}))
				return card(rows...)
			})),
		},
	}
}

func editorURIMatch(cx *core.Scope, m *AppModel, idx int) core.Node {
	return ui.Select[uriMatch]{
		Disabled:    m.EditBusy.Get,
		TestID:      fmt.Sprintf("editor-uri-match-%d", idx),
		Label:       locales.UriMatchDetection(cx),
		Placeholder: locales.UriMatchUnknown(cx),
		Style:       core.Style{Width: core.Pt(180), Height: core.Pt(editorFieldHeight)},
		Options: []ui.Option[uriMatch]{
			{Value: uriMatch{}, Label: locales.UriMatchDefault(cx)},
			{Value: uriMatch{mode: 0, explicit: true}, Label: locales.UriMatchBaseDomain(cx)},
			{Value: uriMatch{mode: 1, explicit: true}, Label: locales.UriMatchHost(cx)},
			{Value: uriMatch{mode: 2, explicit: true}, Label: locales.UriMatchStartsWith(cx)},
			{Value: uriMatch{mode: 3, explicit: true}, Label: locales.UriMatchExact(cx)},
			{Value: uriMatch{mode: 4, explicit: true}, Label: locales.UriMatchRegularExpression(cx)},
			{Value: uriMatch{mode: 5, explicit: true}, Label: locales.UriMatchNever(cx)},
		},
		Value: func() uriMatch {
			d := m.EditDraft.Get()
			if d == nil || idx >= len(d.URIs) {
				return uriMatch{}
			}
			return d.URIs[idx].Match
		},
		OnChange: func(match uriMatch) {
			m.MutateDraft(func(d *EditDraft) {
				if idx < len(d.URIs) {
					d.URIs[idx].Match = match
				}
			})
		},
	}
}

func removeButton(cx *core.Scope, m *AppModel, label string, onPress func()) core.Node {
	return ui.Button{
		Disabled: m.EditBusy.Get,
		Icon:     lucide.X,
		Label:    label,
		Variant:  ui.ButtonGhost,
		Side:     24,
		IconSize: 12,
		Tint:     func() core.Color { return themeColor(cx, "gv-fg3") },
		OnPress:  onPress,
	}
}

func addRow(m *AppModel, testID, label string, onPress func()) core.Node {
	return core.View{
		Disabled: m.EditBusy.Get,
		TestID:   testID,
		Role:     core.RoleButton,
		Label:    label,
		Class:    "flex-row items-center gap-2 px-4 h-[40px] active:bg-gv-fill",
		OnPress:  func(core.PressEvent) { onPress() },
		Children: []core.Node{
			core.View{
				Class:    "w-[16px] h-[16px] rounded-full items-center justify-center bg-gv-accent",
				Children: []core.Node{icon(lucide.Plus(), 11, "text-white")},
			},
			core.Text{Class: "text-[13px] font-medium text-gv-accent", Content: label},
		},
	}
}

func editorCardFields(m *AppModel) core.Node {
	cx := m.Scope
	return section(locales.CardDetails(cx), card(
		formRow(locales.Cardholder(cx), draftInput(m, "editor-cardholder", locales.NameOnCard(cx), func(d *EditDraft) string { return d.Cardholder }, func(d *EditDraft, v string) { d.Cardholder = v })),
		formRow(locales.Brand(cx), draftInput(m, "editor-brand", locales.BrandPlaceholder(cx), func(d *EditDraft) string { return d.Brand }, func(d *EditDraft, v string) { d.Brand = v })),
		formRow(locales.CardNumberLabel(cx), draftInputMono(m, "editor-card-number", "1234 5678 9012 3456", func(d *EditDraft) string { return d.CardNumber }, func(d *EditDraft, v string) { d.CardNumber = v })),
		formRow(locales.Expiration(cx), core.View{
			Class: "flex-1 flex-row items-center gap-2",
			Children: []core.Node{
				flexed(draftInput(m, "editor-exp-month", locales.ExpiryMonthPlaceholder(cx), func(d *EditDraft) string { return d.ExpMonth }, func(d *EditDraft, v string) { d.ExpMonth = v })),
				core.Text{Class: "text-[13px] text-gv-fg3", Content: "/"},
				flexed(draftInput(m, "editor-exp-year", locales.ExpiryYearPlaceholder(cx), func(d *EditDraft) string { return d.ExpYear }, func(d *EditDraft, v string) { d.ExpYear = v })),
			},
		}),
		formRow(locales.SecurityCode(cx), draftInputMono(m, "editor-card-code", locales.SecurityCodePlaceholder(cx), func(d *EditDraft) string { return d.CardCode }, func(d *EditDraft, v string) { d.CardCode = v })),
	))
}

func editorIdentityFields(m *AppModel) core.Node {
	cx := m.Scope
	pair := func(a, b core.Node) core.Node {
		return core.View{Class: "flex-1 flex-row items-center gap-2", Children: []core.Node{flexed(a), flexed(b)}}
	}
	return core.View{
		Class: "gap-5",
		Children: []core.Node{
			section(locales.Personal(cx), card(
				formRow(locales.Name(cx), pair(
					draftInput(m, "editor-first-name", locales.FirstName(cx), func(d *EditDraft) string { return d.FirstName }, func(d *EditDraft, v string) { d.FirstName = v }),
					draftInput(m, "editor-last-name", locales.LastName(cx), func(d *EditDraft) string { return d.LastName }, func(d *EditDraft, v string) { d.LastName = v }),
				)),
				formRow(locales.Company(cx), draftInput(m, "editor-company", locales.Company(cx), func(d *EditDraft) string { return d.Company }, func(d *EditDraft, v string) { d.Company = v })),
				formRow(locales.Email(cx), draftInput(m, "editor-ident-email", locales.EmailPlaceholder(cx), func(d *EditDraft) string { return d.Email }, func(d *EditDraft, v string) { d.Email = v })),
				formRow(locales.Phone(cx), draftInput(m, "editor-ident-phone", locales.PhonePlaceholder(cx), func(d *EditDraft) string { return d.Phone }, func(d *EditDraft, v string) { d.Phone = v })),
			)),
			section(locales.Address(cx), card(
				formRow(locales.Street(cx), draftInput(m, "editor-ident-addr", locales.StreetPlaceholder(cx), func(d *EditDraft) string { return d.Address1 }, func(d *EditDraft, v string) { d.Address1 = v })),
				formRow(locales.City(cx), draftInput(m, "editor-ident-city", locales.City(cx), func(d *EditDraft) string { return d.City }, func(d *EditDraft, v string) { d.City = v })),
				formRow(locales.StateZip(cx), pair(
					draftInput(m, "editor-ident-state", locales.StateRegion(cx), func(d *EditDraft) string { return d.State }, func(d *EditDraft, v string) { d.State = v }),
					draftInput(m, "editor-ident-postal", locales.PostalCode(cx), func(d *EditDraft) string { return d.PostalCode }, func(d *EditDraft, v string) { d.PostalCode = v }),
				)),
				formRow(locales.Country(cx), draftInput(m, "editor-ident-country", locales.Country(cx), func(d *EditDraft) string { return d.Country }, func(d *EditDraft, v string) { d.Country = v })),
			)),
		},
	}
}

func editorSSHKeyFields(m *AppModel) core.Node {
	cx := m.Scope
	keyInput := func(testID, placeholder string, multiline bool, get func(*EditDraft) string, set func(*EditDraft, string)) core.Node {
		in := ui.Input{
			Disabled:    m.EditBusy.Get,
			TestID:      testID,
			Placeholder: placeholder,
			Multiline:   multiline,
			Class:       "font-mono",
			Value: func() string {
				if d := m.EditDraft.Get(); d != nil {
					return get(d)
				}
				return ""
			},
			OnChange: func(v string) { m.MutateDraft(func(d *EditDraft) { set(d, v) }) },
		}
		if multiline {
			in.Style = core.Style{MinHeight: core.Pt(120)}
		}
		return flexed(in)
	}
	return section(locales.TypeSSHKey(cx), card(
		formRow(locales.PrivateKey(cx), keyInput("editor-ssh-private", "-----BEGIN OPENSSH PRIVATE KEY-----", true,
			func(d *EditDraft) string { return d.SSHPrivate },
			func(d *EditDraft, v string) {
				d.SSHPrivate = v
				deriveSSHFromDraft(d)
			})),
		formRow(locales.SshKeyPassphrase(cx), flexed(ui.Input{
			Disabled:    m.EditBusy.Get,
			TestID:      "editor-ssh-passphrase",
			Placeholder: locales.SshKeyPassphrasePlaceholder(cx),
			Masked:      true,
			OnBlur:      settleSecureInput,
			Value: func() string {
				if d := m.EditDraft.Get(); d != nil {
					return d.SSHPassphrase
				}
				return ""
			},
			OnChange: func(v string) {
				m.MutateDraft(func(d *EditDraft) {
					d.SSHPassphrase = v
					deriveSSHFromDraft(d)
				})
			},
		})),
		formRow(locales.PublicKey(cx), keyInput("editor-ssh-public", "ssh-ed25519 AAAA…", false,
			func(d *EditDraft) string { return d.SSHPublic }, func(d *EditDraft, v string) { d.SSHPublic = v })),
		formRow(locales.Fingerprint(cx), keyInput("editor-ssh-fingerprint", "SHA256:…", false,
			func(d *EditDraft) string { return d.SSHFinger }, func(d *EditDraft, v string) { d.SSHFinger = v })),
		core.Dynamic(func(cx *core.Scope) core.Node { return sshLinkRows(cx, m) }),
		formRow(locales.Type(cx), ui.Select[string]{
			Disabled: m.EditBusy.Get,
			TestID:   "editor-ssh-type",
			Style:    core.Style{FlexGrow: 1},
			Options: []ui.Option[string]{
				{Value: "ed25519", Label: locales.SshAlgoEd25519(cx)},
				{Value: "hybrid44", Label: locales.SshAlgoHybrid44(cx)},
				{Value: "hybrid87", Label: locales.SshAlgoHybrid87(cx)},
			},
			Value: func() string {
				if d := m.EditDraft.Get(); d != nil && d.SSHGenAlgo != "" {
					return d.SSHGenAlgo
				}
				return "ed25519"
			},
			OnChange: func(v string) { m.MutateDraft(func(d *EditDraft) { d.SSHGenAlgo = v }) },
		}),
		core.Show{
			When: func() bool {
				d := m.EditDraft.Get()
				return d != nil && d.SSHGenAlgo != "" && d.SSHGenAlgo != "ed25519"
			},
			Then: func(cx *core.Scope) core.Node {
				return core.Text{TestID: "editor-ssh-hybrid-hint", Class: "px-4 pb-1 text-[11.5px] text-gv-fg2", Content: locales.SshKeyHybridHint(cx)}
			},
		},
		core.View{
			Class: "flex-row items-center justify-end px-4 py-2",
			Children: []core.Node{
				core.Dynamic(func(cx *core.Scope) core.Node {
					label := locales.GenerateSSHKey(cx)
					if d := m.EditDraft.Get(); d != nil && (d.SSHGenAlgo == "hybrid44" || d.SSHGenAlgo == "hybrid87") {
						label = locales.GenerateHybridKey(cx)
					}
					return ui.Button{
						Disabled: m.EditBusy.Get,
						TestID:   "editor-ssh-generate",
						Text:     label,
						Icon:     lucide.WandSparkles,
						Variant:  ui.ButtonSecondary,
						OnPress:  m.GenerateDraftSSHKey,
					}
				}),
			},
		},
	))
}

func editorBankAccountFields(m *AppModel) core.Node {
	cx := m.Scope
	return section(locales.TypeBankAccount(cx), card(
		formRow(locales.BankName(cx), draftInput(m, "editor-bank-name", locales.BankName(cx), func(d *EditDraft) string { return d.BankName }, func(d *EditDraft, v string) { d.BankName = v })),
		formRow(locales.NameOnAccount(cx), draftInput(m, "editor-bank-name-on-account", locales.NameOnAccount(cx), func(d *EditDraft) string { return d.NameOnAccount }, func(d *EditDraft, v string) { d.NameOnAccount = v })),
		formRow(locales.AccountType(cx), draftInput(m, "editor-bank-account-type", locales.AccountType(cx), func(d *EditDraft) string { return d.AccountType }, func(d *EditDraft, v string) { d.AccountType = v })),
		formRow(locales.AccountNumber(cx), draftInputMono(m, "editor-bank-account-number", locales.AccountNumber(cx), func(d *EditDraft) string { return d.AccountNumber }, func(d *EditDraft, v string) { d.AccountNumber = v })),
		formRow(locales.RoutingNumber(cx), draftInputMono(m, "editor-bank-routing-number", locales.RoutingNumber(cx), func(d *EditDraft) string { return d.RoutingNumber }, func(d *EditDraft, v string) { d.RoutingNumber = v })),
		formRow(locales.BranchNumber(cx), draftInputMono(m, "editor-bank-branch-number", locales.BranchNumber(cx), func(d *EditDraft) string { return d.BranchNumber }, func(d *EditDraft, v string) { d.BranchNumber = v })),
		formRow(locales.Pin(cx), draftInputMono(m, "editor-bank-pin", locales.Pin(cx), func(d *EditDraft) string { return d.BankPin }, func(d *EditDraft, v string) { d.BankPin = v })),
		formRow(locales.SwiftCode(cx), draftInputMono(m, "editor-bank-swift", locales.SwiftCode(cx), func(d *EditDraft) string { return d.SwiftCode }, func(d *EditDraft, v string) { d.SwiftCode = v })),
		formRow(locales.Iban(cx), draftInputMono(m, "editor-bank-iban", locales.Iban(cx), func(d *EditDraft) string { return d.IBAN }, func(d *EditDraft, v string) { d.IBAN = v })),
		formRow(locales.BankContactPhone(cx), draftInput(m, "editor-bank-phone", locales.BankContactPhone(cx), func(d *EditDraft) string { return d.BankPhone }, func(d *EditDraft, v string) { d.BankPhone = v })),
	))
}

func editorDriversLicenseFields(m *AppModel) core.Node {
	cx := m.Scope
	pair := func(a, b core.Node) core.Node {
		return core.View{Class: "flex-1 flex-row items-center gap-2", Children: []core.Node{flexed(a), flexed(b)}}
	}
	return section(locales.TypeDriversLicense(cx), card(
		formRow(locales.Name(cx), pair(
			draftInput(m, "editor-lic-first-name", locales.FirstName(cx), func(d *EditDraft) string { return d.FirstName }, func(d *EditDraft, v string) { d.FirstName = v }),
			draftInput(m, "editor-lic-last-name", locales.LastName(cx), func(d *EditDraft) string { return d.LastName }, func(d *EditDraft, v string) { d.LastName = v }),
		)),
		formRow(locales.MiddleName(cx), draftInput(m, "editor-lic-middle-name", locales.MiddleName(cx), func(d *EditDraft) string { return d.MiddleName }, func(d *EditDraft, v string) { d.MiddleName = v })),
		formRow(locales.DateOfBirth(cx), draftInputMono(m, "editor-lic-dob", "1990-01-15", func(d *EditDraft) string { return d.LicDateOfBirth }, func(d *EditDraft, v string) { d.LicDateOfBirth = v })),
		formRow(locales.LicenseNumber(cx), draftInputMono(m, "editor-lic-number", locales.LicenseNumber(cx), func(d *EditDraft) string { return d.License }, func(d *EditDraft, v string) { d.License = v })),
		formRow(locales.IssuingCountry(cx), draftInput(m, "editor-lic-country", locales.IssuingCountry(cx), func(d *EditDraft) string { return d.LicIssuingCountry }, func(d *EditDraft, v string) { d.LicIssuingCountry = v })),
		formRow(locales.IssuingState(cx), draftInput(m, "editor-lic-state", locales.IssuingState(cx), func(d *EditDraft) string { return d.LicIssuingState }, func(d *EditDraft, v string) { d.LicIssuingState = v })),
		formRow(locales.IssueDate(cx), draftInputMono(m, "editor-lic-issue-date", "2020-06-01", func(d *EditDraft) string { return d.LicIssueDate }, func(d *EditDraft, v string) { d.LicIssueDate = v })),
		formRow(locales.ExpirationDate(cx), draftInputMono(m, "editor-lic-expiration", "2028-06-01", func(d *EditDraft) string { return d.LicExpirationDate }, func(d *EditDraft, v string) { d.LicExpirationDate = v })),
		formRow(locales.IssuingAuthority(cx), draftInput(m, "editor-lic-authority", locales.IssuingAuthority(cx), func(d *EditDraft) string { return d.LicIssuingAuthority }, func(d *EditDraft, v string) { d.LicIssuingAuthority = v })),
		formRow(locales.LicenseClass(cx), draftInput(m, "editor-lic-class", locales.LicenseClass(cx), func(d *EditDraft) string { return d.LicLicenseClass }, func(d *EditDraft, v string) { d.LicLicenseClass = v })),
	))
}

func editorPassportFields(m *AppModel) core.Node {
	cx := m.Scope
	return section(locales.TypePassport(cx), card(
		formRow(locales.Surname(cx), draftInput(m, "editor-pass-surname", locales.Surname(cx), func(d *EditDraft) string { return d.PassSurname }, func(d *EditDraft, v string) { d.PassSurname = v })),
		formRow(locales.GivenName(cx), draftInput(m, "editor-pass-given-name", locales.GivenName(cx), func(d *EditDraft) string { return d.PassGivenName }, func(d *EditDraft, v string) { d.PassGivenName = v })),
		formRow(locales.DateOfBirth(cx), draftInputMono(m, "editor-pass-dob", "1990-01-15", func(d *EditDraft) string { return d.PassDateOfBirth }, func(d *EditDraft, v string) { d.PassDateOfBirth = v })),
		formRow(locales.Sex(cx), draftInput(m, "editor-pass-sex", locales.Sex(cx), func(d *EditDraft) string { return d.PassSex }, func(d *EditDraft, v string) { d.PassSex = v })),
		formRow(locales.PassportType(cx), draftInput(m, "editor-pass-type", locales.PassportType(cx), func(d *EditDraft) string { return d.PassType }, func(d *EditDraft, v string) { d.PassType = v })),
		formRow(locales.BirthPlace(cx), draftInput(m, "editor-pass-birth-place", locales.BirthPlace(cx), func(d *EditDraft) string { return d.PassBirthPlace }, func(d *EditDraft, v string) { d.PassBirthPlace = v })),
		formRow(locales.Nationality(cx), draftInput(m, "editor-pass-nationality", locales.Nationality(cx), func(d *EditDraft) string { return d.PassNationality }, func(d *EditDraft, v string) { d.PassNationality = v })),
		formRow(locales.IssuingCountry(cx), draftInput(m, "editor-pass-country", locales.IssuingCountry(cx), func(d *EditDraft) string { return d.PassIssuingCountry }, func(d *EditDraft, v string) { d.PassIssuingCountry = v })),
		formRow(locales.PassportNumber(cx), draftInputMono(m, "editor-pass-number", locales.PassportNumber(cx), func(d *EditDraft) string { return d.Passport }, func(d *EditDraft, v string) { d.Passport = v })),
		formRow(locales.NationalIdentificationNumber(cx), draftInputMono(m, "editor-pass-national-id", locales.NationalIdentificationNumber(cx), func(d *EditDraft) string { return d.PassNationalID }, func(d *EditDraft, v string) { d.PassNationalID = v })),
		formRow(locales.IssuingAuthority(cx), draftInput(m, "editor-pass-authority", locales.IssuingAuthority(cx), func(d *EditDraft) string { return d.PassIssuingAuthority }, func(d *EditDraft, v string) { d.PassIssuingAuthority = v })),
		formRow(locales.IssueDate(cx), draftInputMono(m, "editor-pass-issue-date", "2020-06-01", func(d *EditDraft) string { return d.PassIssueDate }, func(d *EditDraft, v string) { d.PassIssueDate = v })),
		formRow(locales.ExpirationDate(cx), draftInputMono(m, "editor-pass-expiration", "2030-06-01", func(d *EditDraft) string { return d.PassExpirationDate }, func(d *EditDraft, v string) { d.PassExpirationDate = v })),
	))
}

func sshKeyComment(d *EditDraft) string {
	return strings.TrimSpace(d.Name)
}

// deriveSSHFromDraft fills the public key and fingerprint from the draft's
// private key, using its passphrase when the key is protected.
func deriveSSHFromDraft(d *EditDraft) {
	if k, err := gen.InspectSSHPrivateKey(d.SSHPrivate, sshKeyComment(d)); err == nil {
		d.SSHPublic, d.SSHFinger = k.PublicKey, k.KeyFingerprint
		return
	}
	if d.SSHPassphrase != "" {
		if k, err := gen.InspectSSHPrivateKeyWithPassphrase(d.SSHPrivate, d.SSHPassphrase, sshKeyComment(d)); err == nil {
			d.SSHPublic, d.SSHFinger = k.PublicKey, k.KeyFingerprint
		}
	}
}

// sshLinkRows is the editor's linked-logins list and picker: the agent
// unlocks a passphrase-protected key with a linked login's password.
func sshLinkRows(cx *core.Scope, m *AppModel) core.Node {
	d := m.EditDraft.Get()
	if d == nil {
		return nil
	}
	var children []core.Node
	for _, id := range d.SSHLinks {
		id := id
		label := id
		if c, err := m.Core.GetCipher(id); err == nil && c != nil {
			label = c.Name
			if c.Login != nil && c.Login.Username != "" {
				label += " · " + c.Login.Username
			}
		}
		children = append(children, formRow(locales.LinkedCredentials(cx), core.View{Class: "flex-row items-center gap-2 flex-1", Children: []core.Node{
			core.Text{Class: "text-[12.5px] text-gv-fg flex-1 truncate", Content: label},
			ui.Button{
				TestID: "editor-ssh-link-remove", Icon: lucide.X, Label: locales.RemoveLink(cx),
				Variant: ui.ButtonGhost, Side: 24, IconSize: 13,
				Disabled: m.EditBusy.Get,
				OnPress: func() {
					m.MutateDraft(func(d *EditDraft) {
						d.SSHLinks = slices.DeleteFunc(d.SSHLinks, func(x string) bool { return x == id })
					})
				},
			},
		}}))
	}
	loginType := api.CipherTypeLogin
	var opts []ui.Option[string]
	for _, s := range m.Core.Search("", state.SearchFilter{Category: state.FilterAll, Type: &loginType}) {
		if s.ID == d.ID || slices.Contains(d.SSHLinks, s.ID) {
			continue
		}
		label := s.Name
		if s.Subtitle != "" {
			label += " · " + s.Subtitle
		}
		opts = append(opts, ui.Option[string]{Value: s.ID, Label: label})
	}
	if len(opts) > 0 {
		children = append(children, formRow(locales.LinkLogin(cx), core.View{Class: "flex-row items-center gap-2 flex-1", Children: []core.Node{
			ui.Select[string]{
				Disabled: m.EditBusy.Get,
				TestID:   "editor-ssh-link-select",
				Style:    core.Style{FlexGrow: 1},
				Options:  opts,
				Value: func() string {
					if d := m.EditDraft.Get(); d != nil {
						return d.SSHLinkPick
					}
					return ""
				},
				OnChange: func(v string) { m.MutateDraft(func(d *EditDraft) { d.SSHLinkPick = v }) },
			},
			ui.Button{
				TestID: "editor-ssh-link-add", Text: locales.LinkLoginButton(cx),
				Variant: ui.ButtonSecondary, Disabled: m.EditBusy.Get,
				OnPress: func() {
					m.MutateDraft(func(d *EditDraft) {
						if d.SSHLinkPick != "" && !slices.Contains(d.SSHLinks, d.SSHLinkPick) {
							d.SSHLinks = append(d.SSHLinks, d.SSHLinkPick)
						}
						d.SSHLinkPick = ""
					})
				},
			},
		}}))
	}
	children = append(children, core.View{
		Class: "flex-row items-center justify-end px-4 py-2",
		Children: []core.Node{
			ui.Button{
				TestID: "editor-ssh-link-create", Text: locales.CreateLinkedLogin(cx),
				Variant: ui.ButtonSecondary, Disabled: m.EditBusy.Get,
				OnPress: func() { m.createLinkedSSHLogin() },
			},
		},
	})
	return core.View{Children: children}
}

// createLinkedSSHLogin saves a new login holding the passphrase typed for
// this key, links it, and clears the inline passphrase: the login becomes
// the credential the agent unlocks the key with.
func (m *AppModel) createLinkedSSHLogin() {
	d := m.EditDraft.Get()
	if d == nil || m.EditBusy.Get() || strings.TrimSpace(d.SSHPassphrase) == "" {
		m.EditError.Set(locales.SshLinkNeedsPassphrase(m.Scope))
		return
	}
	name := strings.TrimSpace(d.Name)
	if name == "" {
		name = locales.SshCredentialDefaultName(m.Scope)
	}
	passphrase := d.SSHPassphrase
	session := d.session
	gen := m.LockGeneration()
	login := &state.Cipher{
		Type:  api.CipherTypeLogin,
		Name:  name,
		Login: &state.Login{Password: passphrase},
	}
	go func() {
		saved, err := m.Core.SaveCipher(context.Background(), login)
		crypto.ZeroBytes([]byte(passphrase))
		m.Scope.Post(func() {
			if !m.StillUnlocked(gen) {
				return
			}
			if err != nil {
				m.EditError.Set(locales.SshLinkCreateFailed(m.Scope) + " (" + m.errorText(err) + ")")
				return
			}
			if cur := m.EditDraft.Get(); cur == nil || cur.session != session {
				return
			}
			m.MutateDraft(func(d *EditDraft) {
				if !slices.Contains(d.SSHLinks, saved.ID) {
					d.SSHLinks = append(d.SSHLinks, saved.ID)
				}
				d.SSHPassphrase = ""
			})
			m.RefreshVaultData()
		})
	}()
}

func (m *AppModel) GenerateDraftSSHKey() {
	d := m.EditDraft.Get()
	if d == nil {
		return
	}
	// A passphrase typed for this key, or the first linked login's
	// password, protects a classically generated key. Hybrid keys
	// cannot be encrypted yet, so they refuse instead of silently
	// generating an unprotected key.
	passphrase := strings.TrimSpace(d.SSHPassphrase)
	if passphrase == "" {
		for _, id := range d.SSHLinks {
			c, cerr := m.Core.GetCipher(id)
			if cerr != nil || c == nil || c.Login == nil || m.PasswordHidden(c) {
				continue
			}
			if c.Login.Password != "" {
				passphrase = c.Login.Password
				break
			}
		}
	}
	var k gen.SSHKey
	var err error
	switch d.SSHGenAlgo {
	case "hybrid44", "hybrid87":
		if passphrase != "" {
			m.EditError.Set(locales.SshHybridPassphraseUnsupported(m.Scope))
			return
		}
		algo := gen.AlgoMLDSA44Ed25519
		if d.SSHGenAlgo == "hybrid87" {
			algo = gen.AlgoMLDSA87P384
		}
		k, err = gen.GenerateCompositeSSHKey(algo, sshKeyComment(d))
	default:
		k, err = gen.GenerateEd25519SSHKeyWithPassphrase(sshKeyComment(d), passphrase)
	}
	if err != nil {
		m.EditError.Set(locales.SshKeyGenerateFailed(m.Scope, m.errorText(err)))
		return
	}
	m.MutateDraft(func(d *EditDraft) {
		d.SSHPrivate, d.SSHPublic, d.SSHFinger = k.PrivateKey, k.PublicKey, k.KeyFingerprint
	})
}

func editorCustomFieldsSection(cx *core.Scope, m *AppModel) core.Node {
	fieldCount := draftCount(cx, m, func(d *EditDraft) int { return len(d.Fields) })
	return section(locales.CustomFields(cx), core.Dynamic(func(cx *core.Scope) core.Node {
		n := fieldCount.Get()
		rows := make([]core.Node, 0, n+1)
		for i := range n {
			idx := i
			field := func(get func(EditFieldDraft) string, set func(*EditFieldDraft, string), placeholder string) core.Node {
				return flexed(sizedInput(base.Input{
					Disabled:      m.EditBusy.Get,
					Placeholder:   placeholder,
					NoAutoCorrect: true,
					Value: func() string {
						cur := m.EditDraft.Get()
						if cur == nil || idx >= len(cur.Fields) {
							return ""
						}
						return get(cur.Fields[idx])
					},
					OnChange: func(v string) {
						m.MutateDraft(func(d *EditDraft) {
							if idx < len(d.Fields) {
								set(&d.Fields[idx], v)
							}
						})
					},
				}, editorFieldHeight))
			}
			rows = append(rows, core.View{
				Class: "flex-row items-center gap-2 pl-4 pr-2 py-2",
				Children: []core.Node{
					ui.Select[int]{
						Disabled: m.EditBusy.Get,
						Style:    core.Style{Width: core.Pt(92)},
						Options: []ui.Option[int]{
							{Value: 0, Label: locales.FieldTypeText(cx)},
							{Value: 1, Label: locales.FieldTypeHidden(cx)},
						},
						Value: func() int {
							cur := m.EditDraft.Get()
							if cur == nil || idx >= len(cur.Fields) {
								return 0
							}
							return cur.Fields[idx].Type
						},
						OnChange: func(t int) {
							m.MutateDraft(func(d *EditDraft) {
								if idx < len(d.Fields) {
									d.Fields[idx].Type = t
								}
							})
						},
					},
					field(func(f EditFieldDraft) string { return f.Name }, func(f *EditFieldDraft, v string) { f.Name = v }, locales.FieldName(cx)),
					field(func(f EditFieldDraft) string { return f.Value }, func(f *EditFieldDraft, v string) { f.Value = v }, locales.FieldValue(cx)),
					removeButton(cx, m, locales.RemoveField(cx), func() {
						m.MutateDraft(func(d *EditDraft) {
							if idx < len(d.Fields) {
								d.Fields = append(d.Fields[:idx], d.Fields[idx+1:]...)
							}
						})
					}),
				},
			})
		}
		rows = append(rows, addRow(m, "editor-add-field", locales.AddField(cx), func() {
			m.MutateDraft(func(d *EditDraft) { d.Fields = append(d.Fields, EditFieldDraft{Type: 0}) })
		}))
		return card(rows...)
	}))
}

// usernameField is the login's username input with the button that opens
// the username generator inside its rim.
func usernameField(cx *core.Scope, m *AppModel) core.Node {
	return core.View{
		Class: "relative",
		Children: []core.Node{
			sizedInput(base.Input{
				Disabled:      m.EditBusy.Get,
				TestID:        "editor-username",
				Placeholder:   locales.EmailPlaceholder(cx),
				NoAutoCorrect: true,
				Value: func() string {
					if d := m.EditDraft.Get(); d != nil {
						return d.Username
					}
					return ""
				},
				OnChange: func(v string) { m.MutateDraft(func(d *EditDraft) { d.Username = v }) },
				Style:    core.Style{Padding: core.Edges{Left: 10, Right: 34}},
			}, editorFieldHeight),
			core.View{
				Class: "absolute right-1 top-0 bottom-0 flex-row items-center",
				Children: []core.Node{
					ui.Button{
						Disabled: m.EditBusy.Get,
						TestID:   "editor-generate-username",
						Icon:     lucide.WandSparkles,
						Label:    locales.GenerateUsername(cx),
						Variant:  ui.ButtonGhost,
						Side:     editorFieldHeight - 8,
						IconSize: 13,
						Tint:     func() core.Color { return themeColor(cx, "gv-accent") },
						OnPress:  m.OpenUsernameGenerator,
					},
				},
			},
		},
	}
}

func draftInput(m *AppModel, testID, placeholder string, get func(*EditDraft) string, set func(*EditDraft, string)) core.Node {
	return draftInputClass(m, testID, placeholder, "", get, set)
}

func draftInputMono(m *AppModel, testID, placeholder string, get func(*EditDraft) string, set func(*EditDraft, string)) core.Node {
	return draftInputClass(m, testID, placeholder, "font-mono", get, set)
}

func draftInputClass(m *AppModel, testID, placeholder, class string, get func(*EditDraft) string, set func(*EditDraft, string)) core.Node {
	return flexed(sizedInput(base.Input{
		TestID:        testID,
		Class:         class,
		Placeholder:   placeholder,
		NoAutoCorrect: true,
		Value: func() string {
			if d := m.EditDraft.Get(); d != nil {
				return get(d)
			}
			return ""
		},
		OnChange: func(v string) {
			m.MutateDraft(func(d *EditDraft) { set(d, v) })
		},
		Disabled: m.EditBusy.Get,
	}, editorFieldHeight))
}
