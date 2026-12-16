package fakeserver

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// fakeSend is one stored send, shaped after Vaultwarden 1.37.5: the
// passwordProof is the client's proof verbatim (the real server stores a
// hash of it), and emails are never returned.
type fakeSend struct {
	id             string
	accessID       string
	typ            int
	name           string
	notes          *string
	key            string
	text           *obj
	fileID         string
	fileName       string
	fileLength     int64
	passwordProof  string
	maxAccessCount *int
	accessCount    int
	expirationDate *time.Time
	deletionDate   time.Time
	disabled       bool
	hideEmail      bool
	blob           []byte
}

func (s *Server) sendJSON(fs *fakeSend) obj {
	authType := 2
	var password any
	if fs.passwordProof != "" {
		authType = 1
		password = fs.passwordProof
	}
	out := obj{
		"id": fs.id, "accessId": fs.accessID, "type": fs.typ, "authType": authType,
		"name": fs.name, "notes": fs.notes, "key": fs.key,
		"text": nil, "file": nil, "password": password, "emails": nil,
		"maxAccessCount": fs.maxAccessCount, "accessCount": fs.accessCount,
		"expirationDate": fs.expirationDate, "deletionDate": fs.deletionDate,
		"disabled": fs.disabled, "hideEmail": fs.hideEmail,
		"revisionDate": time.Now().UTC(), "object": "send",
	}
	if fs.text != nil {
		out["text"] = *fs.text
	}
	if fs.fileID != "" {
		out["file"] = obj{
			"id": fs.fileID, "fileName": fs.fileName,
			"size": strconv.FormatInt(fs.fileLength, 10), "sizeName": fmt.Sprintf("%d B", fs.fileLength),
		}
	}
	return out
}

type sendBody struct {
	Type           int        `json:"type"`
	AuthType       int        `json:"authType"`
	Name           string     `json:"name"`
	Notes          *string    `json:"notes"`
	Key            string     `json:"key"`
	Text           *obj       `json:"text"`
	File           *sendFileB `json:"file"`
	FileLength     *int64     `json:"fileLength"`
	Password       *string    `json:"password"`
	MaxAccessCount *int       `json:"maxAccessCount"`
	ExpirationDate *time.Time `json:"expirationDate"`
	DeletionDate   time.Time  `json:"deletionDate"`
	Disabled       bool       `json:"disabled"`
	HideEmail      bool       `json:"hideEmail"`
}

type sendFileB struct {
	ID       string `json:"id"`
	FileName string `json:"fileName"`
}

func (s *Server) newFakeSend(body *sendBody) *fakeSend {
	idBytes := make([]byte, 16)
	_, _ = rand.Read(idBytes)
	accessBytes := make([]byte, 16)
	_, _ = rand.Read(accessBytes)
	fs := &fakeSend{
		id:             fmt.Sprintf("%x-%x-%x-%x-%x", idBytes[0:4], idBytes[4:6], idBytes[6:8], idBytes[8:10], idBytes[10:16]),
		accessID:       base64.RawURLEncoding.EncodeToString(accessBytes),
		typ:            body.Type,
		name:           body.Name,
		notes:          body.Notes,
		key:            body.Key,
		text:           body.Text,
		passwordProof:  "",
		maxAccessCount: body.MaxAccessCount,
		expirationDate: body.ExpirationDate,
		deletionDate:   body.DeletionDate,
		disabled:       body.Disabled,
		hideEmail:      body.HideEmail,
	}
	if body.Password != nil {
		fs.passwordProof = *body.Password
	}
	if body.File != nil {
		fs.fileName = body.File.FileName
	}
	if body.FileLength != nil {
		fs.fileLength = *body.FileLength
	}
	return fs
}

func (s *Server) applySendBody(fs *fakeSend, body *sendBody) {
	fs.name = body.Name
	fs.notes = body.Notes
	fs.key = body.Key
	fs.text = body.Text
	fs.maxAccessCount = body.MaxAccessCount
	fs.expirationDate = body.ExpirationDate
	fs.deletionDate = body.DeletionDate
	fs.disabled = body.Disabled
	fs.hideEmail = body.HideEmail
	if body.File != nil && body.File.FileName != "" {
		fs.fileName = body.File.FileName
	}
	if body.Password != nil {
		fs.passwordProof = *body.Password
	}
}

func (s *Server) findSendByFileID(fileID string) *fakeSend {
	for _, fs := range s.sends {
		if fs.fileID == fileID {
			return fs
		}
	}
	return nil
}

func (s *Server) sendAccessDenied(fs *fakeSend) string {
	now := time.Now()
	switch {
	case fs.disabled:
		return "Send is disabled"
	case !fs.deletionDate.After(now):
		return "Send has expired"
	case fs.expirationDate != nil && !fs.expirationDate.After(now):
		return "Send has expired"
	case fs.maxAccessCount != nil && fs.accessCount >= *fs.maxAccessCount:
		return "Send has reached its access limit"
	}
	return ""
}

// sendsAPI handles /api/sends… inside api(). It reports whether it answered.
func (s *Server) sendsAPI(w http.ResponseWriter, r *http.Request, parts []string) bool {
	if len(parts) < 2 || parts[1] != "sends" {
		return false
	}
	switch {
	case r.URL.Path == "/api/sends" && r.Method == http.MethodGet:
		s.mu.Lock()
		data := []obj{}
		for _, fs := range s.sends {
			data = append(data, s.sendJSON(fs))
		}
		s.mu.Unlock()
		writeJSON(w, 200, obj{"data": data, "object": "list", "continuationToken": nil})
		return true
	case r.URL.Path == "/api/sends" && r.Method == http.MethodPost:
		var body sendBody
		if json.NewDecoder(r.Body).Decode(&body) != nil || body.Type == 1 {
			writeJSON(w, 400, obj{"message": "File sends use /sends/file/v2"})
			return true
		}
		s.mu.Lock()
		fs := s.newFakeSend(&body)
		s.sends[fs.id] = fs
		s.sendAccess[fs.accessID] = fs.id
		out := s.sendJSON(fs)
		s.mu.Unlock()
		writeJSON(w, 200, out)
		return true
	case r.URL.Path == "/api/sends/file/v2" && r.Method == http.MethodPost:
		var body sendBody
		if json.NewDecoder(r.Body).Decode(&body) != nil {
			writeJSON(w, 400, obj{"message": "Bad send"})
			return true
		}
		s.mu.Lock()
		fs := s.newFakeSend(&body)
		idBytes := make([]byte, 32)
		_, _ = rand.Read(idBytes)
		fs.fileID = hex.EncodeToString(idBytes)
		s.sends[fs.id] = fs
		s.sendAccess[fs.accessID] = fs.id
		out := s.sendJSON(fs)
		s.mu.Unlock()
		writeJSON(w, 200, obj{
			"fileUploadType": 0, "object": "send-fileUpload",
			"url": "/sends/" + fs.id + "/" + fs.fileID, "sendResponse": out,
		})
		return true
	case len(parts) == 5 && parts[2] == "access" && parts[3] == "file" && r.Method == http.MethodPost:
		fileID := parts[4]
		s.mu.Lock()
		fs := s.findSendByFileID(fileID)
		s.mu.Unlock()
		if fs == nil {
			writeJSON(w, 404, obj{"message": "Not found"})
			return true
		}
		s.mu.Lock()
		if msg := s.sendAccessDenied(fs); msg != "" {
			s.mu.Unlock()
			writeJSON(w, 400, obj{"message": msg})
			return true
		}
		fs.accessCount++
		sendID := fs.id
		s.mu.Unlock()
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		writeJSON(w, 200, obj{
			"id": fileID, "object": "send-fileDownload",
			"url": "/api/sends/" + sendID + "/" + fileID + "?t=" + tok,
		})
		return true
	case len(parts) == 3 && parts[2] == "access" && r.Method == http.MethodPost:
		var body struct {
			ID string `json:"id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		s.mu.Lock()
		fs := s.sends[s.sendAccess[body.ID]]
		s.mu.Unlock()
		if fs == nil {
			writeJSON(w, 404, obj{"message": "Not found"})
			return true
		}
		s.mu.Lock()
		if msg := s.sendAccessDenied(fs); msg != "" {
			s.mu.Unlock()
			writeJSON(w, 400, obj{"message": msg})
			return true
		}
		fs.accessCount++
		out := obj{
			"id": fs.accessID, "type": fs.typ, "name": fs.name,
			"text": fs.text, "expirationDate": fs.expirationDate,
			"creatorIdentifier": nil, "object": "send-access",
		}
		if fs.fileID != "" {
			out["text"] = nil
			out["file"] = obj{"id": fs.fileID, "fileName": fs.fileName, "size": strconv.FormatInt(fs.fileLength, 10), "sizeName": fmt.Sprintf("%d B", fs.fileLength)}
		}
		s.mu.Unlock()
		writeJSON(w, 200, out)
		return true
	case len(parts) == 5 && parts[3] == "file" && r.Method == http.MethodPost:
		sendID, fileID := parts[2], parts[4]
		mr, err := r.MultipartReader()
		if err != nil {
			writeJSON(w, 400, obj{"message": "Expected multipart upload"})
			return true
		}
		var data []byte
		for {
			part, err := mr.NextPart()
			if err != nil {
				break
			}
			if part.FormName() == "data" {
				data, _ = io.ReadAll(part)
			}
		}
		s.mu.Lock()
		fs := s.sends[sendID]
		s.mu.Unlock()
		if fs == nil || fs.fileID != fileID {
			writeJSON(w, 404, obj{"message": "Not found"})
			return true
		}
		s.mu.Lock()
		if int64(len(data)) != fs.fileLength {
			s.mu.Unlock()
			writeJSON(w, 400, obj{"message": "Uploaded size does not match the announced length"})
			return true
		}
		fs.blob = data
		s.mu.Unlock()
		w.WriteHeader(200)
		return true
	case len(parts) == 4 && r.Method == http.MethodGet:
		// Blob download: /api/sends/{sendID}/{fileID}?t=…
		sendID, fileID := parts[2], parts[3]
		s.mu.Lock()
		fs := s.sends[sendID]
		tok := s.sendTokens[r.URL.Query().Get("t")]
		var blob []byte
		if fs != nil && fs.fileID == fileID && tok == sendID {
			blob = fs.blob
		}
		s.mu.Unlock()
		if blob == nil {
			w.WriteHeader(404)
			return true
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(blob)
		return true
	case len(parts) == 4 && parts[3] == "remove-password" && r.Method == http.MethodPut:
		s.mu.Lock()
		fs := s.sends[parts[2]]
		if fs != nil {
			fs.passwordProof = ""
		}
		s.mu.Unlock()
		if fs == nil {
			writeJSON(w, 404, obj{"message": "Not found"})
		} else {
			w.WriteHeader(200)
		}
		return true
	case len(parts) == 3 && r.Method == http.MethodGet:
		s.mu.Lock()
		fs := s.sends[parts[2]]
		var out obj
		if fs != nil {
			out = s.sendJSON(fs)
		}
		s.mu.Unlock()
		if fs == nil {
			writeJSON(w, 404, obj{"message": "Not found"})
		} else {
			writeJSON(w, 200, out)
		}
		return true
	case len(parts) == 3 && r.Method == http.MethodPut:
		var body sendBody
		if json.NewDecoder(r.Body).Decode(&body) != nil {
			writeJSON(w, 400, obj{"message": "Bad send"})
			return true
		}
		s.mu.Lock()
		fs := s.sends[parts[2]]
		if fs != nil {
			s.applySendBody(fs, &body)
			out := s.sendJSON(fs)
			s.mu.Unlock()
			writeJSON(w, 200, out)
			return true
		}
		s.mu.Unlock()
		writeJSON(w, 404, obj{"message": "Not found"})
		return true
	case len(parts) == 3 && r.Method == http.MethodDelete:
		s.mu.Lock()
		fs := s.sends[parts[2]]
		if fs != nil {
			delete(s.sends, fs.id)
			delete(s.sendAccess, fs.accessID)
		}
		s.mu.Unlock()
		if fs == nil {
			writeJSON(w, 404, obj{"message": "Not found"})
		} else {
			w.WriteHeader(200)
		}
		return true
	case len(parts) == 5 && parts[3] == "file" && r.Method == http.MethodGet:
		// Renew upload URL: only Bitwarden's server has this; answer 404.
		writeJSON(w, 404, obj{"message": "Not found"})
		return true
	}
	return false
}

// sendAccessGrant answers grant_type=send_access in the token endpoint.
func (s *Server) sendAccessGrant(w http.ResponseWriter, r *http.Request) {
	f := r.PostForm
	accessID := f.Get("send_id")
	s.mu.Lock()
	fs := s.sends[s.sendAccess[accessID]]
	s.mu.Unlock()
	if fs == nil {
		writeJSON(w, 400, obj{"error": "invalid_grant", "send_access_error_type": "send_id_invalid"})
		return
	}
	if fs.passwordProof != "" {
		proof := f.Get("password_hash_b64")
		if proof == "" {
			writeJSON(w, 400, obj{"error": "invalid_grant", "send_access_error_type": "password_hash_b64_required"})
			return
		}
		if proof != fs.passwordProof {
			writeJSON(w, 400, obj{"error": "invalid_grant", "send_access_error_type": "password_hash_b64_invalid"})
			return
		}
	}
	s.mu.Lock()
	s.tokenSeq++
	token := "send-token-" + strconv.Itoa(s.tokenSeq)
	s.tokens[token] = "send_access"
	s.sendTokens[token] = fs.id
	s.mu.Unlock()
	writeJSON(w, 200, obj{"access_token": token, "token_type": "Bearer", "expires_in": 120})
}
