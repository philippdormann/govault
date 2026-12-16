package state

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/crypto"
)

// SendView is a send with its name, notes and text decrypted for the
// owner. URL is the share link, rebuilt from the send's stored key.
type SendView struct {
	ID             string
	AccessID       string
	Type           int
	Name           string
	Notes          string
	Text           string
	Hidden         bool
	FileName       string
	FileSize       int64
	HasPassword    bool
	AuthType       int
	MaxAccessCount *int
	AccessCount    int
	ExpirationDate *time.Time
	DeletionDate   time.Time
	Disabled       bool
	HideEmail      bool
	URL            string
}

// SendCreate is what creating a send needs. Text sends use Text; file
// sends use FileName and Data. Password is plaintext when set; Deletion
// zero means seven days from now.
type SendCreate struct {
	Name           string
	Notes          string
	Text           string
	Hidden         bool
	FileName       string
	Data           []byte
	Password       string
	MaxAccessCount *int
	ExpirationDate *time.Time
	DeletionDate   time.Time
	HideEmail      bool
}

var (
	// ErrSendWrongPassword means a password-protected send was received
	// with a missing or wrong password.
	ErrSendWrongPassword = errors.New("state: the send password is wrong or missing")
	// ErrSendNeedsEmail means the send only opens for specific people
	// after an email verification code, which GoVault does not complete.
	ErrSendNeedsEmail = errors.New("state: this send is for specific people and needs an email verification code")
)

const sendMaxDeletionDays = 31

func sendDeletionDate(want time.Time, now time.Time) time.Time {
	if want.IsZero() {
		return now.Add(7 * 24 * time.Hour)
	}
	if latest := now.Add(sendMaxDeletionDays * 24 * time.Hour); want.After(latest) {
		return latest
	}
	if earliest := now.Add(2 * time.Minute); want.Before(earliest) {
		return earliest
	}
	return want
}

func (o *op) sendWebVaultURL() string {
	base := o.s.TrustedServerURL(o.accountID)
	if base == "" && o.snap != nil {
		base = o.snap.ServerURL
	}
	return api.WebVaultURL(base)
}

// decryptSend unwraps a send's seed with the user key, derives the send
// key and decrypts its fields. The seed is wiped before returning.
func (o *op) decryptSend(enc *api.Send) (SendView, error) {
	userKey, err := o.itemKey(nil)
	if err != nil {
		return SendView{}, err
	}
	defer userKey.Zero()
	encKey, err := crypto.ParseEncString(enc.Key)
	if err != nil {
		return SendView{}, err
	}
	seed, err := crypto.DecryptBytes(encKey, userKey)
	if err != nil {
		return SendView{}, err
	}
	view, err := decryptSendFields(enc, seed, o.sendWebVaultURL())
	crypto.ZeroBytes(seed)
	return view, err
}

func decryptSendFields(enc *api.Send, seed []byte, webVault string) (SendView, error) {
	key, err := crypto.SendKeyFromSeed(seed)
	if err != nil {
		return SendView{}, err
	}
	defer key.Zero()
	dec := func(s string) (string, error) {
		if s == "" {
			return "", nil
		}
		es, err := crypto.ParseEncString(s)
		if err != nil {
			return "", err
		}
		return crypto.DecryptString(es.String(), key)
	}
	name, err := dec(enc.Name)
	if err != nil {
		return SendView{}, err
	}
	notes := ""
	if enc.Notes != nil {
		if notes, err = dec(*enc.Notes); err != nil {
			return SendView{}, err
		}
	}
	view := SendView{
		ID: enc.ID, AccessID: enc.AccessID, Type: enc.Type, Name: name, Notes: notes,
		HasPassword:    enc.Password != nil && *enc.Password != "",
		MaxAccessCount: enc.MaxAccessCount, AccessCount: enc.AccessCount,
		ExpirationDate: enc.ExpirationDate, DeletionDate: enc.DeletionDate,
		Disabled: enc.Disabled, HideEmail: enc.HideEmail,
		URL: sendShareURL(webVault, enc.AccessID, seed),
	}
	if enc.AuthType != nil {
		view.AuthType = *enc.AuthType
	} else if view.HasPassword {
		view.AuthType = api.SendAuthPassword
	} else {
		view.AuthType = api.SendAuthNone
	}
	if enc.Text != nil {
		view.Hidden = enc.Text.Hidden
		if view.Text, err = dec(enc.Text.Text); err != nil {
			return SendView{}, err
		}
	}
	if enc.File != nil {
		view.FileSize = enc.File.SizeBytes()
		if view.FileName, err = dec(enc.File.FileName); err != nil {
			return SendView{}, err
		}
	}
	return view, nil
}

func sendShareURL(webVault, accessID string, seed []byte) string {
	if accessID == "" || len(seed) == 0 {
		return ""
	}
	return strings.TrimRight(webVault, "/") + "/#/send/" + accessID + "/" + crypto.SendURLKey(seed)
}

// buildSendRequest encrypts a new send under seed and returns the
// request body. The caller owns seed and wipes it; file sends encrypt
// their blob with the same seed first.
func buildSendRequest(o *op, req SendCreate, seed []byte, fileNameEnc string, fileLength int64) (*api.SendRequest, error) {
	userKey, err := o.itemKey(nil)
	if err != nil {
		return nil, err
	}
	defer userKey.Zero()
	key, err := crypto.SendKeyFromSeed(seed)
	if err != nil {
		return nil, err
	}
	defer key.Zero()
	encKey, err := crypto.EncryptBytes(seed, userKey)
	if err != nil {
		return nil, err
	}
	enc := func(plain string) (string, error) { return crypto.EncryptString(plain, key) }
	name, err := enc(req.Name)
	if err != nil {
		return nil, err
	}
	body := &api.SendRequest{
		Name:           name,
		Key:            encKey.String(),
		DeletionDate:   sendDeletionDate(req.DeletionDate, time.Now()),
		ExpirationDate: req.ExpirationDate,
		MaxAccessCount: req.MaxAccessCount,
		HideEmail:      req.HideEmail,
	}
	if req.Notes != "" {
		encNotes, err := enc(req.Notes)
		if err != nil {
			return nil, err
		}
		body.Notes = &encNotes
	}
	if req.Password != "" {
		proof := crypto.SendPasswordProof(req.Password, seed)
		body.Password = &proof
		body.AuthType = api.SendAuthPassword
	} else {
		body.AuthType = api.SendAuthNone
	}
	if fileNameEnc != "" || req.Data != nil {
		body.Type = api.SendTypeFile
		if fileLength > 0 {
			body.FileLength = &fileLength
		}
	} else {
		body.Type = api.SendTypeText
		text, err := enc(req.Text)
		if err != nil {
			return nil, err
		}
		body.Text = &api.SendText{Text: text, Hidden: req.Hidden}
	}
	return body, nil
}

func (s *Service) ListSends(ctx context.Context) ([]SendView, error) {
	o, err := s.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer o.end()
	encList, err := withAuth(o, func(ctx context.Context, tok string) ([]api.Send, error) {
		return o.client.ListSends(ctx, tok)
	})
	if err != nil {
		return nil, err
	}
	views := make([]SendView, 0, len(encList))
	for i := range encList {
		view, err := o.decryptSend(&encList[i])
		if err != nil {
			return nil, err
		}
		views = append(views, view)
	}
	sort.Slice(views, func(i, j int) bool { return views[i].DeletionDate.Before(views[j].DeletionDate) })
	return views, nil
}

func (s *Service) CreateTextSend(ctx context.Context, req SendCreate) (SendView, error) {
	o, err := s.beginOp(ctx)
	if err != nil {
		return SendView{}, err
	}
	defer o.end()
	seed, err := crypto.GenerateSendSeed()
	if err != nil {
		return SendView{}, err
	}
	defer crypto.ZeroBytes(seed)
	body, err := buildSendRequest(o, req, seed, "", 0)
	if err != nil {
		return SendView{}, err
	}
	created, err := withAuth(o, func(ctx context.Context, tok string) (*api.Send, error) {
		return o.client.CreateSend(ctx, tok, body)
	})
	if err != nil {
		return SendView{}, err
	}
	return decryptSendFields(created, seed, o.sendWebVaultURL())
}

// CreateFileSend encrypts, announces and uploads a file send. A failed
// upload deletes the announced send, so no half-open send is left behind.
func (s *Service) CreateFileSend(ctx context.Context, req SendCreate) (SendView, error) {
	if len(req.Data) > api.MaxAttachmentSize {
		return SendView{}, api.ErrAttachmentTooLarge
	}
	o, err := s.beginOp(ctx)
	if err != nil {
		return SendView{}, err
	}
	defer o.end()
	seed, err := crypto.GenerateSendSeed()
	if err != nil {
		return SendView{}, err
	}
	defer crypto.ZeroBytes(seed)
	key, err := crypto.SendKeyFromSeed(seed)
	if err != nil {
		return SendView{}, err
	}
	defer key.Zero()
	encData, err := crypto.EncryptBuffer(req.Data, key)
	if err != nil {
		return SendView{}, err
	}
	encName, err := crypto.EncryptString(req.FileName, key)
	if err != nil {
		return SendView{}, err
	}
	body, err := buildSendRequest(o, req, seed, encName, int64(len(encData)))
	if err != nil {
		return SendView{}, err
	}
	body.File = &api.SendFile{FileName: encName}
	created, err := withAuth(o, func(ctx context.Context, tok string) (*api.SendFileUpload, error) {
		return o.client.CreateFileSend(ctx, tok, body)
	})
	if err != nil {
		return SendView{}, err
	}
	if created.SendResponse == nil {
		return SendView{}, fmt.Errorf("state: the server created no send")
	}
	send := created.SendResponse
	if send.File == nil || send.File.ID == "" {
		return SendView{}, fmt.Errorf("state: the server allocated no file for the send")
	}
	upload := func() error {
		switch created.FileUploadType {
		case 0: // direct
			return withAuthErr(o, func(ctx context.Context, tok string) error {
				return o.client.UploadSendFileData(ctx, tok, send.ID, send.File.ID, encName, encData)
			})
		case 1: // Azure
			uploadURL := created.URL
			if api.AzureUploadExpired(uploadURL, time.Now()) {
				renewed, rerr := withAuth(o, func(ctx context.Context, tok string) (string, error) {
					return o.client.RenewSendUploadURL(ctx, tok, send.ID, send.File.ID)
				})
				if rerr != nil {
					return rerr
				}
				uploadURL = renewed
			}
			return o.client.UploadAzureBlob(o.ctx, uploadURL, encData)
		default:
			return fmt.Errorf("state: the server asked for an unsupported file upload type %d", created.FileUploadType)
		}
	}
	if err := upload(); err != nil {
		_ = withAuthErr(o, func(ctx context.Context, tok string) error {
			return o.client.DeleteSend(ctx, tok, send.ID)
		})
		return SendView{}, err
	}
	return o.decryptSend(send)
}

func withAuthErr(o *op, fn func(ctx context.Context, token string) error) error {
	_, err := withAuth(o, func(ctx context.Context, token string) (struct{}, error) {
		return struct{}{}, fn(ctx, token)
	})
	return err
}

func (s *Service) DeleteSend(ctx context.Context, sendID string) error {
	o, err := s.beginOp(ctx)
	if err != nil {
		return err
	}
	defer o.end()
	return withAuthErr(o, func(ctx context.Context, tok string) error {
		return o.client.DeleteSend(ctx, tok, sendID)
	})
}

func (s *Service) RemoveSendPassword(ctx context.Context, sendID string) error {
	o, err := s.beginOp(ctx)
	if err != nil {
		return err
	}
	defer o.end()
	return withAuthErr(o, func(ctx context.Context, tok string) error {
		return o.client.RemoveSendPassword(ctx, tok, sendID)
	})
}

// SetSendDisabled deactivates or reactivates a send. The update echoes
// the stored encrypted fields verbatim and flips only Disabled; a stored
// password hash is never sent back, so the password is preserved.
func (s *Service) SetSendDisabled(ctx context.Context, sendID string, disabled bool) error {
	o, err := s.beginOp(ctx)
	if err != nil {
		return err
	}
	defer o.end()
	enc, err := withAuth(o, func(ctx context.Context, tok string) (*api.Send, error) {
		return o.client.GetSend(ctx, tok, sendID)
	})
	if err != nil {
		return err
	}
	body := sendUpdateRequest(enc, true)
	body.Disabled = disabled
	_, err = withAuth(o, func(ctx context.Context, tok string) (*api.Send, error) {
		return o.client.UpdateSend(ctx, tok, sendID, body)
	})
	return err
}

func sendUpdateRequest(enc *api.Send, keepText bool) *api.SendRequest {
	auth := api.SendAuthNone
	if enc.AuthType != nil {
		auth = *enc.AuthType
	} else if enc.Password != nil && *enc.Password != "" {
		auth = api.SendAuthPassword
	}
	body := &api.SendRequest{
		Type:           enc.Type,
		AuthType:       auth,
		Name:           enc.Name,
		Notes:          enc.Notes,
		Key:            enc.Key,
		Password:       nil,
		MaxAccessCount: enc.MaxAccessCount,
		ExpirationDate: enc.ExpirationDate,
		DeletionDate:   enc.DeletionDate,
		Disabled:       enc.Disabled,
		HideEmail:      enc.HideEmail,
	}
	if keepText && enc.Text != nil {
		text := *enc.Text
		body.Text = &text
	}
	if enc.File != nil {
		body.File = &api.SendFile{FileName: enc.File.FileName}
	}
	if auth == api.SendAuthEmail && enc.Emails != nil {
		body.Emails = enc.Emails
	}
	return body
}

// ReceivedSend is a send as its recipient opened it.
type ReceivedSend = api.ReceivedSend

// ReceiveSend opens a send link as an anonymous recipient. A
// password-protected send needs its password; an email-protected send
// cannot be opened by GoVault (ErrSendNeedsEmail). It needs no sign-in:
// the link key is the only secret.
func (s *Service) ReceiveSend(ctx context.Context, accessID, urlKey, password string) (ReceivedSend, error) {
	s.mu.RLock()
	client := s.apiClient
	s.mu.RUnlock()
	if client == nil {
		return ReceivedSend{}, ErrLoggedOut
	}
	got, err := client.ReceiveSend(ctx, accessID, urlKey, password)
	switch {
	case errors.Is(err, api.ErrSendPasswordRequired):
		return ReceivedSend{}, ErrSendWrongPassword
	case errors.Is(err, api.ErrSendEmailRequired):
		return ReceivedSend{}, ErrSendNeedsEmail
	}
	return got, err
}
