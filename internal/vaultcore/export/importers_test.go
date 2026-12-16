package export

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"

	"github.com/txchen/govault/internal/vaultcore/api"
)

func TestReadChromeCSV(t *testing.T) {
	data := []byte("name,url,username,password,note\n" +
		"example.com,https://example.com/login,alice,\"p,w\"\"x\",\"line1\nline2\"\n" +
		",android://aabbcc@com.example.app/,bob,pw2,\n")
	format, ok := DetectCSVImport(data)
	if !ok || format != FormatChrome {
		t.Fatalf("detect = %q %v", format, ok)
	}
	v, err := ReadCSVImport(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Items) != 2 {
		t.Fatalf("items = %d", len(v.Items))
	}
	first := v.Items[0]
	if first.Name != "example.com" || val(first.Login.Username) != "alice" || val(first.Login.Password) != "p,w\"x" {
		t.Errorf("first = %+v login %+v", first.Name, first.Login)
	}
	if val(first.Notes) != "line1\nline2" {
		t.Errorf("notes = %q", val(first.Notes))
	}
	second := v.Items[1]
	if second.Name != "com.example.app" || len(second.Login.URIs) != 1 || val(second.Login.URIs[0].URI) != "androidapp://com.example.app" {
		t.Errorf("second = %+v uris %+v", second.Name, second.Login.URIs)
	}
}

func TestReadFirefoxCSV(t *testing.T) {
	data := []byte("\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"\r\n" +
		"\"https://www.example.com\",\"alice\",\"pw\",\"\",\"\",\"{abc}\",\"1700000000000\",\"\",\"\"\r\n" +
		"\"chrome://FirefoxAccounts\",\"sync\",\"{}\",\"\",\"\",\"{def}\",\"\",\"\",\"\"")
	v, err := ReadCSVImport(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Items) != 1 {
		t.Fatalf("items = %d, want the sync row skipped", len(v.Items))
	}
	if v.Items[0].Name != "example.com" {
		t.Errorf("name = %q", v.Items[0].Name)
	}
}

func TestReadSafariCSV(t *testing.T) {
	data := []byte("Title,URL,Username,Password,Notes,OTPAuth\n" +
		"Example,https://example.com,alice,pw,hi there,otpauth://totp?secret=JBSWY3DPEHPK3PXP&digits=6\n")
	format, ok := DetectCSVImport(data)
	if !ok || format != FormatSafari {
		t.Fatalf("detect = %q %v", format, ok)
	}
	v, err := ReadCSVImport(data)
	if err != nil {
		t.Fatal(err)
	}
	it := v.Items[0]
	if it.Name != "Example" || val(it.Login.TOTP) == "" || !strings.HasPrefix(val(it.Login.TOTP), "otpauth://totp?") {
		t.Errorf("item = %+v totp %q", it.Name, val(it.Login.TOTP))
	}
}

func TestReadLastPassCSV(t *testing.T) {
	data := []byte("url,username,password,totp,extra,name,grouping,fav\n" +
		"https://example.com,alice,pw,,\"multi\nline note\",Example,Work\\Dev,1\n" +
		"http://sn,,,,\"NoteType:Credit Card\nName on Card:Jane Doe\nNumber:4111111111111111\nSecurity Code:123\nExpiration Date:June,2028\nNotes:card note\",Visa Card,,0\n" +
		"http://sn,,,,Just a note,Plain,,0\n" +
		"http://group,,,,,EmptyFolder,EmptyFolder,\n")
	format, ok := DetectCSVImport(data)
	if !ok || format != FormatLastPass {
		t.Fatalf("detect = %q %v", format, ok)
	}
	v, err := ReadCSVImport(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Items) != 3 {
		t.Fatalf("items = %d (%+v)", len(v.Items), v.Items)
	}
	first := v.Items[0]
	if !first.Favorite || val(first.Notes) != "multi\nline note" {
		t.Errorf("first fav=%v notes=%q", first.Favorite, val(first.Notes))
	}
	if first.FolderID == nil || v.Folders[0].Name != "Work/Dev" {
		t.Errorf("folder = %v %+v", first.FolderID, v.Folders)
	}
	card := v.Items[1]
	if card.Type != api.CipherTypeCard || val(card.Card.Number) != "4111111111111111" || val(card.Card.ExpMonth) != "6" || val(card.Card.ExpYear) != "2028" {
		t.Errorf("card = %+v %+v notes %q", card.Type, card.Card, val(card.Notes))
	}
	note := v.Items[2]
	if note.Type != api.CipherTypeSecureNote || val(note.Notes) != "Just a note" {
		t.Errorf("note = %+v %q", note.Type, val(note.Notes))
	}
	foundEmpty := false
	for _, f := range v.Folders {
		if f.Name == "EmptyFolder" {
			foundEmpty = true
		}
	}
	if !foundEmpty {
		t.Errorf("empty folder placeholder not created: %+v", v.Folders)
	}
}

func puxZip(t *testing.T, doc string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("export.data")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(doc)); err != nil {
		t.Fatal(err)
	}
	// Attachments ride along and are ignored.
	w2, _ := zw.Create("files/abc__recovery.txt")
	_, _ = w2.Write([]byte("secret"))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestRead1PUX(t *testing.T) {
	doc := `{"accounts":[{"attrs":{"uuid":"acc1"},"vaults":[
	 {"attrs":{"uuid":"v1","name":"Personal","type":"P"},"items":[
	  {"uuid":"i1","favIndex":1,"categoryUuid":"001","state":"active","updatedAt":1700000000,
	   "overview":{"title":"Example","url":"https://example.com","urls":[{"label":"","url":"https://example.com/login"}],"tags":["media","social"]},
	   "details":{"notesPlain":"hello","passwordHistory":[{"value":"old1","time":1600000000},{"value":"old2","time":1690000000}],
	    "loginFields":[{"value":"alice","name":"username","fieldType":"T","designation":"username"},{"value":"pw","name":"password","fieldType":"P","designation":"password"}],
	    "sections":[{"title":"Security","fields":[{"title":"one-time password","id":"TOTP_1","value":{"totp":"JBSWY3DPEHPK3PXP"}}]}]}},
	  {"uuid":"i2","categoryUuid":"002","state":"archived","updatedAt":1700000100,
	   "overview":{"title":"Visa"},
	   "details":{"sections":[{"title":"Card","fields":[
	    {"title":"number","id":"ccnum","value":{"concealed":"4111111111111111"}},
	    {"title":"cvv","id":"cvv","value":{"concealed":"123"}},
	    {"title":"cardholder","id":"cardholder","value":{"string":"Jane Doe"}},
	    {"title":"expiry","id":"expiry","value":{"monthYear":202804}}]}]}}
	 ]},
	 {"attrs":{"uuid":"v2","name":"Work","type":"U"},"items":[
	  {"uuid":"i3","categoryUuid":"001","state":"active",
	   "overview":{"title":"Work login"},
	   "details":{"loginFields":[{"value":"bob","designation":"username"}],
	    "sections":[{"title":"Extra","fields":[{"title":"PIN","id":"pin","value":{"concealed":"9876"},"guarded":true}]}]}}
	 ]}
	]}]}`
	v, err := Read1PUX(puxZip(t, doc))
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Items) != 3 {
		t.Fatalf("items = %d", len(v.Items))
	}
	login := v.Items[0]
	if login.Type != api.CipherTypeLogin || !login.Favorite || val(login.Login.Username) != "alice" || val(login.Login.Password) != "pw" {
		t.Errorf("login = %+v %+v", login.Type, login.Login)
	}
	if val(login.Login.TOTP) != "JBSWY3DPEHPK3PXP" {
		t.Errorf("totp = %q", val(login.Login.TOTP))
	}
	if len(login.Login.URIs) != 1 || val(login.Login.URIs[0].URI) != "https://example.com/login" {
		t.Errorf("uris = %+v", login.Login.URIs)
	}
	if len(login.PasswordHistory) != 2 || login.PasswordHistory[0].Password != "old2" {
		t.Errorf("history = %+v", login.PasswordHistory)
	}
	// First tag names the folder; all tags become Tag fields.
	folderNames := map[string]string{}
	for _, f := range v.Folders {
		folderNames[f.ID] = f.Name
	}
	if folderNames[val(login.FolderID)] != "Media" {
		t.Errorf("login folder = %q folders %+v", folderNames[val(login.FolderID)], v.Folders)
	}
	tags := 0
	for _, f := range login.Fields {
		if val(f.Name) == "Tag" {
			tags++
		}
	}
	if tags != 2 {
		t.Errorf("tag fields = %d (%+v)", tags, login.Fields)
	}
	card := v.Items[1]
	if card.Type != api.CipherTypeCard || val(card.Card.Number) != "4111111111111111" || val(card.Card.Brand) != "Visa" || val(card.Card.ExpMonth) != "4" || val(card.Card.ExpYear) != "2028" {
		t.Errorf("card = %+v", card.Card)
	}
	if card.ArchivedDate == nil {
		t.Error("archived card has no archive date")
	}
	work := v.Items[2]
	if work.Reprompt != 1 {
		t.Errorf("guarded field did not set reprompt: %+v", work)
	}
	if folderNames[val(work.FolderID)] != "Work" {
		t.Errorf("work folder = %q", folderNames[val(work.FolderID)])
	}
	pinHidden := false
	for _, f := range work.Fields {
		if val(f.Name) == "PIN" && f.Type == 1 {
			pinHidden = true
		}
	}
	if !pinHidden {
		t.Errorf("PIN not a hidden field: %+v", work.Fields)
	}
}

func TestReadCSVImportRejectsUnknown(t *testing.T) {
	if _, err := ReadCSVImport([]byte("a,b,c\n1,2,3\n")); err == nil {
		t.Fatal("unknown CSV accepted")
	}
	if _, err := Read1PUX([]byte("not a zip")); err == nil {
		t.Fatal("non-1pux accepted")
	}
}
