package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/txchen/govault/internal/vaultcore/crypto"
)

// Send types and authentication types, as the server defines them.
const (
	SendTypeText = 0
	SendTypeFile = 1
)

const (
	SendAuthEmail    = 0
	SendAuthPassword = 1
	SendAuthNone     = 2
)

// Send is a Bitwarden Send as the server returns it: every secret field is
// still an EncString for the derived send key, and Key is the seed
// encrypted with the owner's user key.
type Send struct {
	ID             string     `json:"id"`
	AccessID       string     `json:"accessId"`
	Type           int        `json:"type"`
	AuthType       *int       `json:"authType"`
	Name           string     `json:"name"`
	Notes          *string    `json:"notes"`
	Key            string     `json:"key"`
	Text           *SendText  `json:"text"`
	File           *SendFile  `json:"file"`
	Password       *string    `json:"password"`
	Emails         *string    `json:"emails"`
	MaxAccessCount *int       `json:"maxAccessCount"`
	AccessCount    int        `json:"accessCount"`
	ExpirationDate *time.Time `json:"expirationDate"`
	DeletionDate   time.Time  `json:"deletionDate"`
	Disabled       bool       `json:"disabled"`
	HideEmail      bool       `json:"hideEmail"`
	RevisionDate   *time.Time `json:"revisionDate"`
}

type SendText struct {
	Text   string `json:"text"`
	Hidden bool   `json:"hidden"`
}

type SendFile struct {
	ID       string          `json:"id"`
	FileName string          `json:"fileName"`
	Size     json.RawMessage `json:"size"`
	SizeName string          `json:"sizeName"`
}

// SizeBytes reads the file size, which servers send as a string.
func (f *SendFile) SizeBytes() int64 {
	if f == nil {
		return 0
	}
	n, _ := flexInt64(f.Size)
	return n
}

func flexInt64(raw json.RawMessage) (int64, error) {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return 0, nil
	}
	if strings.HasPrefix(s, `"`) {
		var str string
		if err := json.Unmarshal(raw, &str); err != nil {
			return 0, err
		}
		s = strings.TrimSpace(str)
	}
	return strconv.ParseInt(s, 10, 64)
}

// SendRequest is a create or update body. Password carries a fresh proof
// or nil (an update then keeps the existing password); Emails is only set
// for email authentication, which older servers reject outright.
type SendRequest struct {
	Type           int        `json:"type"`
	AuthType       int        `json:"authType"`
	Name           string     `json:"name"`
	Notes          *string    `json:"notes"`
	Key            string     `json:"key"`
	Text           *SendText  `json:"text"`
	File           *SendFile  `json:"file"`
	FileLength     *int64     `json:"fileLength,omitempty"`
	Password       *string    `json:"password"`
	Emails         *string    `json:"emails"`
	MaxAccessCount *int       `json:"maxAccessCount"`
	ExpirationDate *time.Time `json:"expirationDate"`
	DeletionDate   time.Time  `json:"deletionDate"`
	Disabled       bool       `json:"disabled"`
	HideEmail      bool       `json:"hideEmail"`
}

// SendFileUpload is the response that begins a file send.
type SendFileUpload struct {
	FileUploadType int    `json:"fileUploadType"`
	URL            string `json:"url"`
	SendResponse   *Send  `json:"sendResponse"`
}

func (c *Client) ListSends(ctx context.Context, accessToken string) ([]Send, error) {
	raw, err := c.do(ctx, http.MethodGet, "/api/sends", "", accessToken, nil, nil)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Data []Send `json:"data"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, err
	}
	return resp.Data, nil
}

func (c *Client) GetSend(ctx context.Context, accessToken, sendID string) (*Send, error) {
	raw, err := c.do(ctx, http.MethodGet, "/api/sends/"+url.PathEscape(sendID), "", accessToken, nil, nil)
	if err != nil {
		return nil, err
	}
	var send Send
	if err := json.Unmarshal(raw, &send); err != nil {
		return nil, err
	}
	return &send, nil
}

func (c *Client) CreateSend(ctx context.Context, accessToken string, req *SendRequest) (*Send, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	raw, err := c.do(ctx, http.MethodPost, "/api/sends", "application/json", accessToken, nil, body)
	if err != nil {
		return nil, err
	}
	var send Send
	if err := json.Unmarshal(raw, &send); err != nil {
		return nil, err
	}
	return &send, nil
}

func (c *Client) CreateFileSend(ctx context.Context, accessToken string, req *SendRequest) (*SendFileUpload, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	raw, err := c.do(ctx, http.MethodPost, "/api/sends/file/v2", "application/json", accessToken, nil, body)
	if err != nil {
		return nil, err
	}
	var resp SendFileUpload
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// UploadSendFileData uploads the encrypted blob for a direct file send,
// the multipart part named by the encrypted file name.
func (c *Client) UploadSendFileData(ctx context.Context, accessToken, sendID, fileID, fileName string, encryptedData []byte) error {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	part, err := w.CreateFormFile("data", fileName)
	if err != nil {
		return err
	}
	if _, err := part.Write(encryptedData); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	_, err = c.do(ctx, http.MethodPost, "/api/sends/"+url.PathEscape(sendID)+"/file/"+url.PathEscape(fileID), w.FormDataContentType(), accessToken, nil, buf.Bytes())
	return err
}

// RenewSendUploadURL asks for a fresh Azure upload URL for a file send
// whose upload has not happened yet. Vaultwarden does not implement it.
func (c *Client) RenewSendUploadURL(ctx context.Context, accessToken, sendID, fileID string) (string, error) {
	raw, err := c.do(ctx, http.MethodGet, "/api/sends/"+url.PathEscape(sendID)+"/file/"+url.PathEscape(fileID), "", accessToken, nil, nil)
	if err != nil {
		return "", err
	}
	var resp SendFileUpload
	if err := json.Unmarshal(raw, &resp); err != nil {
		return "", err
	}
	if resp.URL == "" {
		return "", fmt.Errorf("api: the server renewed no upload URL")
	}
	return resp.URL, nil
}

func (c *Client) UpdateSend(ctx context.Context, accessToken, sendID string, req *SendRequest) (*Send, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	raw, err := c.do(ctx, http.MethodPut, "/api/sends/"+url.PathEscape(sendID), "application/json", accessToken, nil, body)
	if err != nil {
		return nil, err
	}
	var send Send
	if err := json.Unmarshal(raw, &send); err != nil {
		return nil, err
	}
	return &send, nil
}

func (c *Client) RemoveSendPassword(ctx context.Context, accessToken, sendID string) error {
	_, err := c.do(ctx, http.MethodPut, "/api/sends/"+url.PathEscape(sendID)+"/remove-password", "", accessToken, nil, nil)
	return err
}

func (c *Client) DeleteSend(ctx context.Context, accessToken, sendID string) error {
	_, err := c.do(ctx, http.MethodDelete, "/api/sends/"+url.PathEscape(sendID), "", accessToken, nil, nil)
	return err
}

// SendAccess is a send as a recipient sees it: no key, no notes.
type SendAccess struct {
	ID                string     `json:"id"`
	Type              int        `json:"type"`
	Name              string     `json:"name"`
	Text              *SendText  `json:"text"`
	File              *SendFile  `json:"file"`
	ExpirationDate    *time.Time `json:"expirationDate"`
	CreatorIdentifier *string    `json:"creatorIdentifier"`
}

// ErrSendPasswordRequired means the send needs its password before access
// can be granted.
var ErrSendPasswordRequired = errors.New("api: this send needs a password")

// ErrSendEmailRequired means the send needs an email verification code.
var ErrSendEmailRequired = errors.New("api: this send needs an email verification code")

// SendAccessToken mints the short-lived access token for a recipient:
// the send_access grant with the access id and, when the send has one, the
// password proof the recipient computed from the link key.
func (c *Client) SendAccessToken(ctx context.Context, accessID, passwordProof string) (string, error) {
	form := url.Values{
		"grant_type": {"send_access"},
		"client_id":  {"send"},
		"scope":      {"api.send.access"},
		"send_id":    {accessID},
	}
	if passwordProof != "" {
		form.Set("password_hash_b64", passwordProof)
	}
	raw, err := c.do(ctx, http.MethodPost, "/identity/connect/token", "application/x-www-form-urlencoded", "", nil, []byte(form.Encode()))
	if err != nil {
		body := ""
		var apiErr *APIError
		if errors.As(err, &apiErr) {
			body = apiErr.Body
		}
		switch accessErrType([]byte(body)) {
		case "password_hash_b64_required", "password_hash_b64_invalid":
			return "", ErrSendPasswordRequired
		case "email_required", "email_and_otp_required":
			return "", ErrSendEmailRequired
		}
		return "", err
	}
	var resp TokenResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return "", err
	}
	if resp.AccessToken == "" {
		return "", fmt.Errorf("api: the server granted no send access token")
	}
	return resp.AccessToken, nil
}

func accessErrType(raw []byte) string {
	var e struct {
		ErrorType string `json:"send_access_error_type"`
	}
	_ = json.Unmarshal(raw, &e)
	return e.ErrorType
}

// AccessSend fetches a send as its recipient, counting one access.
func (c *Client) AccessSend(ctx context.Context, sendToken, accessID string) (*SendAccess, error) {
	body, err := json.Marshal(map[string]string{"id": accessID})
	if err != nil {
		return nil, err
	}
	raw, err := c.do(ctx, http.MethodPost, "/api/sends/access", "application/json", sendToken, nil, body)
	if err != nil {
		return nil, err
	}
	var access SendAccess
	if err := json.Unmarshal(raw, &access); err != nil {
		return nil, err
	}
	return &access, nil
}

// ReceivedSend is a send as its recipient opened it.
type ReceivedSend struct {
	Type     int
	Text     string
	Hidden   bool
	FileName string
	Data     []byte
}

// ReceiveSend opens a send link as an anonymous recipient: it mints an
// access token from the link's access id and key, then reads the send.
// A password-protected send needs its password; an email-protected send
// fails with ErrSendEmailRequired.
func (c *Client) ReceiveSend(ctx context.Context, accessID, urlKey, password string) (ReceivedSend, error) {
	seed, err := crypto.SendSeedFromURLKey(urlKey)
	if err != nil {
		return ReceivedSend{}, err
	}
	defer crypto.ZeroBytes(seed)
	proof := ""
	if password != "" {
		proof = crypto.SendPasswordProof(password, seed)
	}
	token, err := c.SendAccessToken(ctx, accessID, proof)
	if err != nil {
		return ReceivedSend{}, err
	}
	access, err := c.AccessSend(ctx, token, accessID)
	if err != nil {
		return ReceivedSend{}, err
	}
	key, err := crypto.SendKeyFromSeed(seed)
	if err != nil {
		return ReceivedSend{}, err
	}
	defer key.Zero()
	dec := func(enc string) (string, error) {
		es, err := crypto.ParseEncString(enc)
		if err != nil {
			return "", err
		}
		return crypto.DecryptString(es.String(), key)
	}
	out := ReceivedSend{Type: access.Type}
	if access.Text != nil {
		out.Hidden = access.Text.Hidden
		if out.Text, err = dec(access.Text.Text); err != nil {
			return ReceivedSend{}, err
		}
	}
	if access.File != nil {
		if out.FileName, err = dec(access.File.FileName); err != nil {
			return ReceivedSend{}, err
		}
		dlURL, err := c.AccessSendFileURL(ctx, token, access.File.ID)
		if err != nil {
			return ReceivedSend{}, err
		}
		encData, err := c.DownloadAttachmentBytes(ctx, token, dlURL)
		if err != nil {
			return ReceivedSend{}, err
		}
		if out.Data, err = crypto.DecryptBuffer(encData, key); err != nil {
			return ReceivedSend{}, err
		}
	}
	return out, nil
}

// AccessSendFileURL mints the download URL for a file send's blob,
// counting one access.
func (c *Client) AccessSendFileURL(ctx context.Context, sendToken, fileID string) (string, error) {
	raw, err := c.do(ctx, http.MethodPost, "/api/sends/access/file/"+url.PathEscape(fileID), "", sendToken, nil, nil)
	if err != nil {
		return "", err
	}
	var resp struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return "", err
	}
	if resp.URL == "" {
		return "", fmt.Errorf("api: the server gave no download URL")
	}
	return resp.URL, nil
}
