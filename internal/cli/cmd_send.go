package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/export"
	"github.com/txchen/govault/internal/vaultcore/profile"
	"github.com/txchen/govault/internal/vaultcore/state"
)

// sendObject is a send as gv prints it: names and text decrypted for the
// owner, plus the share link.
type sendObject struct {
	ID             string  `json:"id"`
	AccessID       string  `json:"accessId"`
	Type           int     `json:"type"`
	AuthType       int     `json:"authType"`
	Name           string  `json:"name"`
	Notes          string  `json:"notes"`
	Text           *sendTx `json:"text"`
	File           *sendFi `json:"file"`
	URL            string  `json:"url"`
	MaxAccessCount *int    `json:"maxAccessCount"`
	AccessCount    int     `json:"accessCount"`
	ExpirationDate any     `json:"expirationDate"`
	DeletionDate   string  `json:"deletionDate"`
	Disabled       bool    `json:"disabled"`
	HideEmail      bool    `json:"hideEmail"`
}

type sendTx struct {
	Text   string `json:"text"`
	Hidden bool   `json:"hidden"`
}

type sendFi struct {
	FileName string `json:"fileName"`
	Size     string `json:"size"`
}

func toSendObject(v state.SendView) sendObject {
	o := sendObject{
		ID: v.ID, AccessID: v.AccessID, Type: v.Type, AuthType: v.AuthType,
		Name: v.Name, Notes: v.Notes, URL: v.URL,
		MaxAccessCount: v.MaxAccessCount, AccessCount: v.AccessCount,
		ExpirationDate: jsTimePtr(v.ExpirationDate), DeletionDate: jsTime(v.DeletionDate),
		Disabled: v.Disabled, HideEmail: v.HideEmail,
	}
	if v.Type == api.SendTypeFile {
		o.File = &sendFi{FileName: v.FileName, Size: strconv.FormatInt(v.FileSize, 10)}
	} else {
		o.Text = &sendTx{Text: v.Text, Hidden: v.Hidden}
	}
	return o
}

func (a *app) sendCmd(p *parsed) response {
	switch p.arg(0) {
	case "list":
		return a.writing(func(w *profile.Writer) response {
			views, err := w.ListSends(a.ctx)
			if err != nil {
				return errResponse(err)
			}
			out := make([]sendObject, len(views))
			for i, v := range views {
				out[i] = toSendObject(v)
			}
			return success(out)
		})
	case "get":
		id := p.arg(1)
		if id == "" {
			return failure("`id` was not provided.")
		}
		return a.writing(func(w *profile.Writer) response {
			views, err := w.ListSends(a.ctx)
			if err != nil {
				return errResponse(err)
			}
			for _, v := range views {
				if v.ID == id || v.AccessID == id {
					return success(toSendObject(v))
				}
			}
			return failure("Not found.")
		})
	case "create":
		return a.createSend(p)
	case "delete":
		id := p.arg(1)
		if id == "" {
			return failure("`id` was not provided.")
		}
		return a.writing(func(w *profile.Writer) response {
			views, err := w.ListSends(a.ctx)
			if err != nil {
				return errResponse(err)
			}
			for _, v := range views {
				if v.ID == id || v.AccessID == id {
					if err := w.DeleteSend(a.ctx, v.ID); err != nil {
						return errResponse(err)
					}
					return msg("Deleted.")
				}
			}
			return failure("Not found.")
		})
	case "edit":
		return failure("gv cannot edit sends yet; delete and recreate the send.")
	default:
		return failure(fmt.Sprintf("`send` subcommand not found: %s.", p.arg(0)))
	}
}

func (a *app) createSend(p *parsed) response {
	req := state.SendCreate{Name: optValue(p, "name"), HideEmail: p.has("hideEmail"), Hidden: p.has("hidden")}
	text, hasText := p.opt("text")
	file := optValue(p, "file")
	switch {
	case hasText && file != "":
		return failure("Give either --text or --file, not both.")
	case hasText:
		req.Text = text
	case file != "":
		data, err := readLimited(file, export.MaxFileSize)
		if err != nil {
			return failure(err.Error())
		}
		req.Data = data
		req.FileName = filepath.Base(file)
	default:
		return failure("Give --text <text> or --file <path> to create a send.")
	}
	if req.Name == "" {
		if req.FileName != "" {
			req.Name = req.FileName
		} else {
			req.Name = "Send"
		}
	}
	if pw, fail := a.sendPassword(p); fail != nil {
		return *fail
	} else {
		req.Password = pw
	}
	if v := optValue(p, "maxAccessCount"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return failure("Invalid --maxAccessCount.")
		}
		req.MaxAccessCount = &n
	}
	if v := optValue(p, "deletionDate"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return failure("Invalid --deletionDate.")
		}
		req.DeletionDate = t
	}
	if v := optValue(p, "expirationDate"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return failure("Invalid --expirationDate.")
		}
		req.ExpirationDate = &t
	}
	return a.writing(func(w *profile.Writer) response {
		var view state.SendView
		var err error
		if file != "" {
			view, err = w.CreateFileSend(a.ctx, req)
		} else {
			view, err = w.CreateTextSend(a.ctx, req)
		}
		if err != nil {
			return errResponse(err)
		}
		return success(toSendObject(view))
	})
}

func (a *app) sendPassword(p *parsed) (string, *response) {
	if file := optValue(p, "passwordfile"); file != "" {
		line, err := readFirstLine(file)
		if err != nil {
			r := failure("Cannot read the password file: " + err.Error())
			return "", &r
		}
		return line, nil
	}
	if name := optValue(p, "passwordenv"); name != "" {
		return a.getenv(name), nil
	}
	return "", nil
}

// receiveCmd opens a send link: `gv receive <url>` or
// `gv receive <accessId> <key>`, with --passwordenv/--passwordfile for a
// password-protected send and --output to save a file send.
func (a *app) receiveCmd(p *parsed) response {
	accessID, key, err := parseSendLink(p.arg(0), p.arg(1))
	if err != nil {
		return failure(err.Error())
	}
	pw, fail := a.sendPassword(p)
	if fail != nil {
		return *fail
	}
	prof, err := a.openProfile()
	if err != nil {
		return errResponse(err)
	}
	got, err := prof.ReceiveSend(a.ctx, accessID, key, pw)
	switch {
	case errors.Is(err, api.ErrSendPasswordRequired):
		return failure("This send needs a password: provide it with --passwordenv or --passwordfile.")
	case errors.Is(err, api.ErrSendEmailRequired):
		return failure("This send is for specific people and needs an email verification code, which gv cannot complete.")
	case err != nil:
		return errResponse(err)
	}
	if output := optValue(p, "output"); output != "" {
		data := got.Data
		if got.Type == api.SendTypeText {
			data = []byte(got.Text)
		}
		if err := writePrivateFile(output, data); err != nil {
			return failure(err.Error())
		}
		return msg("Saved to " + output)
	}
	if got.Type == api.SendTypeFile {
		return failure(fmt.Sprintf("This send is a file (%s): save it with --output.", got.FileName))
	}
	return str(got.Text)
}

func parseSendLink(arg, keyArg string) (accessID, key string, err error) {
	if arg == "" {
		return "", "", errors.New("Give a send URL or access id.")
	}
	if idx := strings.Index(arg, "#/send/"); idx >= 0 {
		rest := arg[idx+len("#/send/"):]
		parts := strings.SplitN(rest, "/", 2)
		if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
			return parts[0], parts[1], nil
		}
		return "", "", errors.New("The send URL is not valid.")
	}
	if keyArg == "" {
		return "", "", errors.New("Give the send key as the second argument, or the full send URL.")
	}
	return arg, keyArg, nil
}

func writePrivateFile(path string, data []byte) error {
	return os.WriteFile(path, data, 0o600)
}
