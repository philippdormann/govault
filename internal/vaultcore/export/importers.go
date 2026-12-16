package export

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/txchen/govault/internal/vaultcore/api"
)

// Import formats ReadCSVImport and Read1PUX accept, beside Bitwarden's own
// CSV. The desktop importer detects them from the file; gv takes them by
// name (see importFormats in internal/cli).
const (
	FormatChrome      = "chrome"
	FormatFirefox     = "firefox"
	FormatSafari      = "safari"
	FormatLastPass    = "lastpass"
	FormatOnePassword = "onepassword1pux"
)

// ErrUnknownCSVImport means the CSV header matches no known importer.
var ErrUnknownCSVImport = errors.New("The file is not a recognized password-manager CSV export (Bitwarden, Chrome, Firefox, Safari or LastPass).")

// ErrNot1PUX means the data is neither a 1password .1pux ZIP nor its
// export.data JSON.
var ErrNot1PUX = errors.New("The file is not a 1Password 1PUX export.")

// csvTable is a parsed CSV with its header row mapped to column indexes by
// lowercase name.
type csvTable struct {
	cols map[string]int
	rows [][]string
}

func parseCSVTable(data []byte) (*csvTable, error) {
	r := csv.NewReader(bytes.NewReader(normalizeCRLF(data)))
	r.LazyQuotes = true
	r.FieldsPerRecord = -1
	records, err := r.ReadAll()
	if err != nil || len(records) == 0 {
		return nil, ErrUnknownCSVImport
	}
	cols := map[string]int{}
	for i, h := range records[0] {
		name := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(h), "\ufeff")))
		if name != "" {
			if _, dup := cols[name]; !dup {
				cols[name] = i
			}
		}
	}
	return &csvTable{cols: cols, rows: records[1:]}, nil
}

func normalizeCRLF(data []byte) []byte {
	return bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
}

func (t *csvTable) has(names ...string) bool {
	for _, n := range names {
		if _, ok := t.cols[n]; ok {
			return true
		}
	}
	return false
}

func (t *csvTable) cell(row []string, names ...string) string {
	for _, n := range names {
		if i, ok := t.cols[n]; ok && i < len(row) {
			return row[i]
		}
	}
	return ""
}

// DetectCSVImport names the importer a CSV export belongs to, from its
// header row. Bitwarden CSVs are recognized by their login_uri column and
// keep the strict ReadCSV reader.
func DetectCSVImport(data []byte) (string, bool) {
	t, err := parseCSVTable(data)
	if err != nil {
		return "", false
	}
	switch {
	case t.has("login_uri"):
		return "bitwarden", true
	case t.has("httprealm"):
		return FormatFirefox, true
	case t.has("grouping"):
		return FormatLastPass, true
	case t.has("title") && t.has("username", "password"):
		return FormatSafari, true
	case t.has("name") && t.has("url", "username", "password"):
		return FormatChrome, true
	}
	return "", false
}

// ReadCSVImport reads a CSV export from Bitwarden, Chrome, Firefox, Safari
// or LastPass into a Vault. Folders get synthetic IDs by name.
func ReadCSVImport(data []byte) (*Vault, error) {
	format, ok := DetectCSVImport(data)
	if !ok {
		return nil, ErrUnknownCSVImport
	}
	if format == "bitwarden" {
		return ReadCSV(data)
	}
	t, err := parseCSVTable(data)
	if err != nil {
		return nil, err
	}
	switch format {
	case FormatChrome:
		return readChromeCSV(t)
	case FormatFirefox:
		return readFirefoxCSV(t)
	case FormatSafari:
		return readSafariCSV(t)
	case FormatLastPass:
		return readLastPassCSV(t)
	}
	return nil, ErrUnknownCSVImport
}

type folderSet struct {
	v   *Vault
	ids map[string]string
}

func newFolderSet(v *Vault) *folderSet { return &folderSet{v: v, ids: map[string]string{}} }

func (f *folderSet) id(name string) *string {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil
	}
	id, ok := f.ids[name]
	if !ok {
		id = fmt.Sprintf("import-folder-%d", len(f.ids))
		f.ids[name] = id
		f.v.Folders = append(f.v.Folders, Folder{ID: id, Name: name})
	}
	return &id
}

func optStr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// fixImportURI trims a URI and gives it an http:// scheme when it has none
// but looks like a host, as Bitwarden's importers do.
func fixImportURI(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 1000 {
		s = s[:1000]
	}
	if s == "" || strings.Contains(s, "://") {
		return s
	}
	if strings.Contains(s, ".") {
		return "http://" + s
	}
	return s
}

func loginItem(id, name string) Item {
	if name == "" {
		name = "--"
	}
	return Item{ID: id, Type: api.CipherTypeLogin, Name: name, Login: &Login{}}
}

func readChromeCSV(t *csvTable) (*Vault, error) {
	v := &Vault{}
	for n, row := range t.rows {
		name := t.cell(row, "name")
		rawURL := fixImportURI(t.cell(row, "url"))
		// Android-app credentials export with an empty name and an
		// android://<cert-hash>@<package>/ URL.
		if name == "" && strings.HasPrefix(rawURL, "android://") {
			if pkg, ok := androidAppPackage(rawURL); ok {
				name = pkg
				rawURL = "androidapp://" + pkg
			}
		}
		it := loginItem(fmt.Sprintf("row %d", n+2), name)
		it.Login.Username = optStr(t.cell(row, "username"))
		it.Login.Password = optStr(t.cell(row, "password"))
		if rawURL != "" {
			it.Login.URIs = []URI{{URI: &rawURL}}
		}
		if note := strings.ReplaceAll(t.cell(row, "note"), "\r\n", "\n"); note != "" {
			it.Notes = &note
		}
		v.Items = append(v.Items, it)
	}
	return v, nil
}

func androidAppPackage(rawURL string) (string, bool) {
	rest := strings.TrimPrefix(rawURL, "android://")
	_, pkg, found := strings.Cut(rest, "@")
	if !found {
		return "", false
	}
	if i := strings.IndexByte(pkg, '/'); i >= 0 {
		pkg = pkg[:i]
	}
	return pkg, pkg != ""
}

func readFirefoxCSV(t *csvTable) (*Vault, error) {
	v := &Vault{}
	for n, row := range t.rows {
		rawURL := fixImportURI(t.cell(row, "url"))
		if rawURL == "chrome://FirefoxAccounts" {
			// The Mozilla-account sync row: its password is a JSON blob
			// of sync keys, not a credential.
			continue
		}
		name := ""
		if u, err := url.Parse(rawURL); err == nil {
			name = strings.TrimPrefix(u.Hostname(), "www.")
		}
		it := loginItem(fmt.Sprintf("row %d", n+2), name)
		it.Login.Username = optStr(t.cell(row, "username"))
		it.Login.Password = optStr(t.cell(row, "password"))
		if rawURL != "" {
			it.Login.URIs = []URI{{URI: &rawURL}}
		}
		v.Items = append(v.Items, it)
	}
	return v, nil
}

func readSafariCSV(t *csvTable) (*Vault, error) {
	v := &Vault{}
	for n, row := range t.rows {
		it := loginItem(fmt.Sprintf("row %d", n+2), t.cell(row, "title"))
		it.Login.Username = optStr(t.cell(row, "username"))
		it.Login.Password = optStr(t.cell(row, "password"))
		it.Login.TOTP = optStr(strings.TrimSpace(t.cell(row, "otpauth")))
		if rawURL := fixImportURI(t.cell(row, "url")); rawURL != "" {
			it.Login.URIs = []URI{{URI: &rawURL}}
		}
		if note := strings.ReplaceAll(t.cell(row, "notes"), "\r\n", "\n"); note != "" {
			it.Notes = &note
		}
		v.Items = append(v.Items, it)
	}
	return v, nil
}

// readLastPassCSV reads a LastPass vault export. groupings become folders
// (a backslash hierarchy becomes a slash hierarchy, as Bitwarden folders
// nest by name), fav=1 marks favorites, and http://sn rows are secure
// notes whose extra field parses by NoteType.
func readLastPassCSV(t *csvTable) (*Vault, error) {
	v := &Vault{}
	folders := newFolderSet(v)
	for n, row := range t.rows {
		id := fmt.Sprintf("row %d", n+2)
		name := t.cell(row, "name")
		rawURL := strings.TrimSpace(t.cell(row, "url"))
		grouping := lastPassGrouping(t.cell(row, "grouping"))
		switch rawURL {
		case "http://group":
			// Empty-folder placeholder: the folder is the entry.
			if grouping == "" {
				grouping = name
			}
			folders.id(grouping)
			continue
		case "http://sn":
			it := lastPassSecureNote(id, name, t.cell(row, "extra"))
			it.Favorite = t.cell(row, "fav") == "1"
			it.FolderID = folders.id(grouping)
			v.Items = append(v.Items, it)
			continue
		}
		it := loginItem(id, name)
		it.Favorite = t.cell(row, "fav") == "1"
		it.FolderID = folders.id(grouping)
		it.Login.Username = optStr(t.cell(row, "username"))
		it.Login.Password = optStr(t.cell(row, "password"))
		if totp := strings.TrimSpace(t.cell(row, "totp")); totp != "" {
			it.Login.TOTP = &totp
		}
		if rawURL != "" && rawURL != "http://" {
			if fixed := fixImportURI(rawURL); fixed != "" {
				it.Login.URIs = []URI{{URI: &fixed}}
			}
		}
		if extra := strings.ReplaceAll(t.cell(row, "extra"), "\r\n", "\n"); extra != "" {
			it.Notes = &extra
		}
		v.Items = append(v.Items, it)
	}
	return v, nil
}

func lastPassGrouping(s string) string {
	s = strings.TrimSpace(s)
	if s == "(none)" {
		return ""
	}
	s = strings.ReplaceAll(s, `\`, "/")
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}

// lastPassSecureNote turns a LastPass secure-note row (url http://sn) into
// an item: Credit Card and Address notes get their typed items, every
// other note type stays a secure note with the extra text verbatim.
func lastPassSecureNote(id, name, extra string) Item {
	extra = strings.ReplaceAll(extra, "\r\n", "\n")
	if name == "" {
		name = "--"
	}
	kv, noteType, notesText, hasType := parseLastPassExtra(extra)
	if !hasType {
		return Item{ID: id, Type: api.CipherTypeSecureNote, Name: name, Notes: optStr(extra), SecureNote: &SecureNote{}}
	}
	leftover := func(exclude ...string) []Field {
		skip := map[string]bool{"NoteType": true, "Notes": true}
		for _, e := range exclude {
			skip[e] = true
		}
		var fields []Field
		for _, k := range kvOrder(kv) {
			if skip[k] || kv[k] == "" {
				continue
			}
			v := kv[k]
			fields = append(fields, Field{Name: &k, Value: &v})
		}
		return fields
	}
	switch noteType {
	case "Credit Card":
		card := &Card{
			CardholderName: optStr(kv["Name on Card"]),
			Number:         optStr(kv["Number"]),
			Code:           optStr(kv["Security Code"]),
		}
		if month, year, ok := parseMonthYear(kv["Expiration Date"]); ok {
			card.ExpMonth = &month
			card.ExpYear = &year
		}
		it := Item{ID: id, Type: api.CipherTypeCard, Name: name, Card: card, Fields: leftover("Name on Card", "Number", "Security Code", "Expiration Date")}
		if notesText != "" {
			it.Notes = &notesText
		}
		return it
	case "Address":
		phone := ""
		if raw := kv["Phone"]; raw != "" {
			var pj struct {
				Num string `json:"num"`
				Ext string `json:"ext"`
			}
			if json.Unmarshal([]byte(raw), &pj) == nil {
				phone = pj.Num
			} else {
				phone = raw
			}
		}
		it := Item{ID: id, Type: api.CipherTypeIdentity, Name: name, Identity: &Identity{
			Title:      optStr(kv["Title"]),
			FirstName:  optStr(kv["First Name"]),
			MiddleName: optStr(kv["Middle Name"]),
			LastName:   optStr(kv["Last Name"]),
			Company:    optStr(kv["Company"]),
			Address1:   optStr(kv["Address 1"]),
			Address2:   optStr(kv["Address 2"]),
			Address3:   optStr(kv["Address 3"]),
			City:       optStr(kv["City / Town"]),
			State:      optStr(kv["State"]),
			PostalCode: optStr(kv["Zip / Postal Code"]),
			Country:    optStr(kv["Country"]),
			Email:      optStr(kv["Email Address"]),
			Phone:      optStr(phone),
			Username:   optStr(kv["Username"]),
		}, Fields: leftover("Title", "First Name", "Middle Name", "Last Name", "Company", "Address 1", "Address 2", "Address 3", "City / Town", "State", "Zip / Postal Code", "Country", "Email Address", "Phone", "Username")}
		if notesText != "" {
			it.Notes = &notesText
		}
		return it
	default:
		return Item{ID: id, Type: api.CipherTypeSecureNote, Name: name, Notes: optStr(extra), SecureNote: &SecureNote{}}
	}
}

// parseLastPassExtra reads the Key:Value lines of a LastPass secure note.
// A "Notes:" line and everything after it is the note text. Order of keys
// is kept by the caller through kvOrder's sorted stability is not needed:
// leftover custom fields are written in map order sorted by kvOrder.
func parseLastPassExtra(extra string) (kv map[string]string, noteType string, notesText string, hasType bool) {
	kv = map[string]string{}
	lines := strings.Split(extra, "\n")
	for i, line := range lines {
		if strings.HasPrefix(line, "Notes:") {
			rest := strings.TrimPrefix(line, "Notes:")
			notesText = strings.TrimSpace(rest + "\n" + strings.Join(lines[i+1:], "\n"))
			break
		}
		key, value, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		key = strings.TrimSpace(key)
		kv[key] = strings.TrimSpace(value)
	}
	noteType, hasType = kv["NoteType"]
	return kv, noteType, notesText, hasType
}

func kvOrder(kv map[string]string) []string {
	keys := make([]string, 0, len(kv))
	for k := range kv {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

var monthNames = map[string]string{
	"january": "1", "february": "2", "march": "3", "april": "4", "may": "5", "june": "6",
	"july": "7", "august": "8", "september": "9", "october": "10", "november": "11", "december": "12",
	"jan": "1", "feb": "2", "mar": "3", "apr": "4", "jun": "6", "jul": "7", "aug": "8",
	"sep": "9", "sept": "9", "oct": "10", "nov": "11", "dec": "12",
}

// parseMonthYear reads LastPass's "June,2028" expiry. A missing or
// "undefined" year means no expiry is stored.
func parseMonthYear(s string) (month, year string, ok bool) {
	parts := strings.Split(s, ",")
	if len(parts) < 2 {
		return "", "", false
	}
	m, found := monthNames[strings.ToLower(strings.TrimSpace(parts[0]))]
	y := strings.TrimSpace(parts[1])
	if !found || y == "" || y == "undefined" {
		return "", "", false
	}
	if _, err := strconv.Atoi(y); err != nil {
		return "", "", false
	}
	return m, y, true
}

// Read1PUX reads a 1Password .1pux export: a ZIP holding export.data JSON,
// or the bare export.data JSON. Attachments (the files/ tree, document
// items' files) are not imported.
func Read1PUX(data []byte) (*Vault, error) {
	jsonData, err := puxJSON(data)
	if err != nil {
		return nil, err
	}
	var doc puxDoc
	if err := json.Unmarshal(jsonData, &doc); err != nil || len(doc.Accounts) == 0 {
		return nil, ErrNot1PUX
	}
	v := &Vault{}
	folders := newFolderSet(v)
	n := 0
	for _, account := range doc.Accounts {
		for _, vault := range account.Vaults {
			for _, item := range vault.Items {
				n++
				it, ok := convert1PuxItem(item, vault, len(account.Vaults), folders)
				if !ok {
					continue
				}
				it.ID = fmt.Sprintf("row %d", n+1)
				v.Items = append(v.Items, it)
			}
		}
	}
	return v, nil
}

func puxJSON(data []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		return data, nil
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, ErrNot1PUX
	}
	for _, f := range zr.File {
		if strings.TrimPrefix(f.Name, "./") == "export.data" {
			rc, err := f.Open()
			if err != nil {
				return nil, ErrNot1PUX
			}
			defer rc.Close()
			out, err := io.ReadAll(io.LimitReader(rc, MaxFileSize))
			if err != nil {
				return nil, ErrNot1PUX
			}
			return out, nil
		}
	}
	return nil, ErrNot1PUX
}

type puxDoc struct {
	Accounts []struct {
		Attrs struct {
			AccountName string `json:"accountName"`
			Name        string `json:"name"`
			Email       string `json:"email"`
			UUID        string `json:"uuid"`
		} `json:"attrs"`
		Vaults []puxVault `json:"vaults"`
	} `json:"accounts"`
}

type puxVault struct {
	Attrs struct {
		UUID string `json:"uuid"`
		Name string `json:"name"`
		Type string `json:"type"`
	} `json:"attrs"`
	Items []puxItem `json:"items"`
}

type puxItem struct {
	UUID         string      `json:"uuid"`
	FavIndex     int         `json:"favIndex"`
	CreatedAt    int64       `json:"createdAt"`
	UpdatedAt    int64       `json:"updatedAt"`
	State        string      `json:"state"`
	CategoryUUID string      `json:"categoryUuid"`
	Overview     puxOverview `json:"overview"`
	Details      puxDetails  `json:"details"`
}

type puxOverview struct {
	Title    string `json:"title"`
	Subtitle string `json:"subtitle"`
	URL      string `json:"url"`
	URLs     []struct {
		Label string `json:"label"`
		URL   string `json:"url"`
	} `json:"urls"`
	Tags []string `json:"tags"`
}

type puxDetails struct {
	LoginFields []struct {
		Value       json.RawMessage `json:"value"`
		ID          string          `json:"id"`
		Name        string          `json:"name"`
		FieldType   string          `json:"fieldType"`
		Type        string          `json:"type"`
		Designation string          `json:"designation"`
	} `json:"loginFields"`
	NotesPlain string `json:"notesPlain"`
	Sections   []struct {
		Title  string     `json:"title"`
		Name   string     `json:"name"`
		Fields []puxField `json:"fields"`
	} `json:"sections"`
	PasswordHistory []struct {
		Value string `json:"value"`
		Time  int64  `json:"time"`
	} `json:"passwordHistory"`
	Password string `json:"password"`
}

type puxField struct {
	Title     string          `json:"title"`
	ID        string          `json:"id"`
	Value     json.RawMessage `json:"value"`
	Guarded   bool            `json:"guarded"`
	Multiline bool            `json:"multiline"`
}

func convert1PuxItem(pux puxItem, vault puxVault, vaultCount int, folders *folderSet) (Item, bool) {
	title := pux.Overview.Title
	if title == "" {
		title = "--"
	}
	notes := strings.ReplaceAll(pux.Details.NotesPlain, "\r\n", "\n")
	it := Item{
		Name:     title,
		Favorite: pux.FavIndex > 0,
		Notes:    optStr(notes),
	}
	if pux.State == "archived" {
		var t time.Time
		if pux.UpdatedAt > 0 {
			t = time.Unix(pux.UpdatedAt, 0).UTC()
		} else {
			t = time.Now().UTC()
		}
		it.ArchivedDate = &t
	}
	// Tags become Tag custom fields; the first tag (title-cased) names the
	// folder when there is no vault folder.
	for _, tag := range pux.Overview.Tags {
		if tag == "" {
			continue
		}
		name, value := "Tag", tag
		it.Fields = append(it.Fields, Field{Name: &name, Value: &value})
	}
	folderName := ""
	if vaultCount > 1 && vault.Attrs.Type != "P" && vault.Attrs.Name != "" {
		folderName = vault.Attrs.Name
	} else if len(pux.Overview.Tags) > 0 {
		folderName = titleCase(pux.Overview.Tags[0])
	}
	it.FolderID = folders.id(folderName)

	// Section fields, tracked so typed mapping can consume some of them.
	var secFields []puxSecField
	for _, sec := range pux.Details.Sections {
		for _, f := range sec.Fields {
			secFields = append(secFields, puxSecField{sec.Title, f})
		}
	}
	consumed := map[int]bool{}
	valueOf := func(f puxField) (string, bool, string) {
		return puxValue(f.Value)
	}
	findByID := func(ids ...string) (int, puxField, bool) {
		for i, sf := range secFields {
			for _, id := range ids {
				if sf.field.ID == id {
					return i, sf.field, true
				}
			}
		}
		return -1, puxField{}, false
	}

	// Username and password: designated login fields first, then section
	// fields titled username/password, then the Password category's value.
	username, password := "", ""
	for _, lf := range pux.Details.LoginFields {
		v, _, _ := puxRawString(lf.Value)
		switch lf.Designation {
		case "username":
			if username == "" {
				username = v
			}
		case "password":
			if password == "" {
				password = v
			}
		}
	}
	for i, sf := range secFields {
		v, _, _ := valueOf(sf.field)
		switch {
		case username == "" && strings.EqualFold(sf.field.Title, "username"):
			username, consumed[i] = v, true
		case password == "" && strings.EqualFold(sf.field.Title, "password"):
			password, consumed[i] = v, true
		}
	}
	if password == "" && pux.Details.Password != "" {
		password = pux.Details.Password
	}

	// TOTP: section fields whose id starts with TOTP_.
	totp := ""
	for i, sf := range secFields {
		if strings.HasPrefix(sf.field.ID, "TOTP_") {
			if v, _, _ := valueOf(sf.field); v != "" {
				totp = v
				consumed[i] = true
			}
		}
	}

	guarded := false
	for i, sf := range secFields {
		if sf.field.Guarded {
			guarded = true
			_ = i
		}
	}
	if guarded {
		it.Reprompt = 1
	}

	urls := make([]URI, 0, len(pux.Overview.URLs))
	for _, u := range pux.Overview.URLs {
		if u := fixImportURI(u.URL); u != "" {
			urls = append(urls, URI{URI: &u})
		}
	}
	if len(urls) == 0 && pux.Overview.URL != "" {
		if u := fixImportURI(pux.Overview.URL); u != "" {
			urls = append(urls, URI{URI: &u})
		}
	}

	// Leftover login fields (no designation) become custom fields.
	for _, lf := range pux.Details.LoginFields {
		if lf.Designation != "" {
			continue
		}
		v, concealed, _ := puxRawString(lf.Value)
		fieldType := lf.FieldType
		if fieldType == "" {
			fieldType = lf.Type
		}
		name := lf.Name
		if name == "" {
			continue
		}
		if fieldType == "P" {
			concealed = true
		}
		f := Field{Name: &name, Value: optStr(v), Type: boolToInt(concealed)}
		it.Fields = append(it.Fields, f)
	}

	history := make([]PasswordHistory, 0, len(pux.Details.PasswordHistory))
	for _, h := range pux.Details.PasswordHistory {
		history = append(history, PasswordHistory{Password: h.Value, LastUsedDate: time.Unix(h.Time, 0).UTC()})
	}
	slices.SortFunc(history, func(a, b PasswordHistory) int {
		return b.LastUsedDate.Compare(a.LastUsedDate)
	})
	if len(history) > 5 {
		history = history[:5]
	}
	it.PasswordHistory = history

	cat := pux.CategoryUUID
	switch {
	case is1PuxLoginCategory(cat):
		it.Type = api.CipherTypeLogin
		it.Login = &Login{Username: optStr(username), Password: optStr(password), TOTP: optStr(totp), URIs: urls}
	case cat == "002":
		it.Type = api.CipherTypeCard
		card := &Card{}
		if i, f, ok := findByID("ccnum"); ok {
			if v, _, _ := valueOf(f); v != "" {
				card.Number = &v
				consumed[i] = true
				if brand := cardBrand(v); brand != "" {
					card.Brand = &brand
				}
			}
		}
		if i, f, ok := findByID("cvv"); ok {
			if v, _, _ := valueOf(f); v != "" {
				card.Code = &v
				consumed[i] = true
			}
		}
		if i, f, ok := findByID("cardholder"); ok {
			if v, _, _ := valueOf(f); v != "" {
				card.CardholderName = &v
				consumed[i] = true
			}
		}
		if i, f, ok := findByID("expiry"); ok {
			if month, year, ok2 := puxMonthYear(f.Value); ok2 {
				card.ExpMonth, card.ExpYear = &month, &year
				consumed[i] = true
			}
		}
		it.Card = card
	case cat == "101":
		it.Type = api.CipherTypeBankAccount
		it.BankAccount = &BankAccount{}
		if i, f, ok := findByID("accountNumber", "acctnum", "number"); ok {
			if v, _, _ := valueOf(f); v != "" {
				it.BankAccount.AccountNumber = &v
				consumed[i] = true
			}
		}
		if i, f, ok := findByID("routingNumber", "routing"); ok {
			if v, _, _ := valueOf(f); v != "" {
				it.BankAccount.RoutingNumber = &v
				consumed[i] = true
			}
		}
	case cat == "114":
		if sshKey, ok := puxSSHKey(secFields, consumed); ok {
			it.Type = api.CipherTypeSSHKey
			it.SSHKey = sshKey
		} else {
			it.Type = api.CipherTypeSecureNote
			it.SecureNote = &SecureNote{}
		}
	case is1PuxIdentityCategory(cat):
		it.Type = api.CipherTypeIdentity
		ident := &Identity{}
		setStr := func(dst **string, ids ...string) {
			if i, f, ok := findByID(ids...); ok {
				if v, _, _ := valueOf(f); v != "" {
					*dst = &v
					consumed[i] = true
				}
			}
		}
		setStr(&ident.FirstName, "firstname")
		setStr(&ident.LastName, "lastname")
		setStr(&ident.MiddleName, "initial")
		setStr(&ident.Company, "company")
		setStr(&ident.Username, "username")
		setStr(&ident.Phone, "defphone", "phone")
		if i, f, ok := findByID("email"); ok {
			if v, _, _ := valueOf(f); v != "" {
				ident.Email = &v
				consumed[i] = true
			}
		}
		if i, f, ok := findByID("address"); ok {
			if addr, ok2 := puxAddress(f.Value); ok2 {
				ident.Address1, ident.City, ident.State, ident.PostalCode, ident.Country = addr.street, addr.city, addr.state, addr.zip, addr.country
				consumed[i] = true
			}
		}
		if ident.FirstName == nil && ident.LastName == nil {
			if i, f, ok := findByID("fullname"); ok {
				if v, _, _ := valueOf(f); v != "" {
					parts := strings.Fields(v)
					if len(parts) > 0 {
						ident.FirstName = &parts[0]
					}
					if len(parts) > 1 {
						last := parts[len(parts)-1]
						ident.LastName = &last
					}
					consumed[i] = true
				}
			}
		}
		it.Identity = ident
	default:
		it.Type = api.CipherTypeSecureNote
		it.SecureNote = &SecureNote{}
	}

	// Remaining section fields become custom fields. File and SSH-key
	// values are attachments/keys this importer does not carry.
	for i, sf := range secFields {
		if consumed[i] {
			continue
		}
		v, concealed, kind := valueOf(sf.field)
		if kind == "file" || kind == "sshKey" || kind == "ssoLogin" || kind == "reference" {
			continue
		}
		if v == "" {
			continue
		}
		name := sf.field.Title
		if name == "" {
			name = sf.section
		}
		if name == "" {
			name = "field"
		}
		it.Fields = append(it.Fields, Field{Name: &name, Value: &v, Type: boolToInt(concealed)})
	}
	if it.Type == api.CipherTypeLogin && it.Login.TOTP == nil && totp != "" {
		// Non-login categories reached the default/secure-note arms with a
		// TOTP secret already consumed above; login items took it directly.
	}
	return it, true
}

func is1PuxLoginCategory(cat string) bool {
	switch cat {
	case "001", "102", "005", "109", "110", "112":
		return true
	}
	return false
}

func is1PuxIdentityCategory(cat string) bool {
	switch cat {
	case "004", "103", "104", "105", "106", "107", "108":
		return true
	}
	return false
}

func titleCase(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return s
	}
	r := []rune(s)
	r[0] = unicode.ToUpper(r[0])
	return string(r)
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func cardBrand(number string) string {
	digits := strings.Map(func(r rune) rune {
		if unicode.IsDigit(r) {
			return r
		}
		return -1
	}, number)
	switch {
	case strings.HasPrefix(digits, "4"):
		return "Visa"
	case len(digits) >= 2 && digits[0] == '5' && digits[1] >= '1' && digits[1] <= '5':
		return "Mastercard"
	case strings.HasPrefix(digits, "34"), strings.HasPrefix(digits, "37"):
		return "American Express"
	case strings.HasPrefix(digits, "6"):
		return "Discover"
	}
	return ""
}

// puxRawString reads a 1Password field value that is a plain JSON string
// or number.
func puxRawString(raw json.RawMessage) (string, bool, string) {
	if len(raw) == 0 {
		return "", false, ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s, false, "string"
	}
	var n json.Number
	if json.Unmarshal(raw, &n) == nil {
		return n.String(), false, "string"
	}
	return "", false, ""
}

// puxValue extracts a display string from a 1Password section-field value:
// a single-key (type) object. concealed and totp are hidden fields.
func puxValue(raw json.RawMessage) (value string, concealed bool, kind string) {
	if len(raw) == 0 || string(raw) == "null" {
		return "", false, ""
	}
	if v, _, k := puxRawString(raw); k != "" {
		return v, false, k
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil {
		return "", false, ""
	}
	// Preferred keys in a stable order.
	for _, key := range []string{"concealed", "string", "url", "phone", "menu", "gender", "totp", "creditCardNumber", "creditCardType"} {
		v, ok := obj[key]
		if !ok {
			continue
		}
		s, _, _ := puxRawString(v)
		if s == "" {
			// Nested object (e.g. email inside totp field): rendered below.
			continue
		}
		kind = key
		if key == "concealed" || key == "totp" {
			concealed = true
			kind = "concealed"
		}
		return s, concealed, kind
	}
	if v, ok := obj["email"]; ok {
		var e struct {
			EmailAddress string `json:"email_address"`
		}
		if json.Unmarshal(v, &e) == nil && e.EmailAddress != "" {
			return e.EmailAddress, false, "email"
		}
		if s, _, _ := puxRawString(v); s != "" {
			return s, false, "email"
		}
	}
	if v, ok := obj["date"]; ok {
		if s, _, _ := puxRawString(v); s != "" {
			if sec, err := strconv.ParseInt(s, 10, 64); err == nil && sec > 0 {
				return time.Unix(sec, 0).UTC().Format("2006-01-02"), false, "date"
			}
		}
		return "", false, "date"
	}
	if v, ok := obj["monthYear"]; ok {
		if m, y, ok2 := puxMonthYearRaw(v); ok2 {
			return m + "/" + y, false, "monthYear"
		}
		return "", false, "monthYear"
	}
	if v, ok := obj["address"]; ok {
		if a, ok2 := puxAddress(v); ok2 {
			parts := []string{val(a.street), val(a.city), val(a.state), val(a.zip), val(a.country)}
			joined := strings.Join(nonEmpty(parts), ", ")
			return joined, false, "address"
		}
		return "", false, "address"
	}
	for _, key := range []string{"file", "sshKey", "ssoLogin", "reference"} {
		if _, ok := obj[key]; ok {
			return "", false, key
		}
	}
	return "", false, ""
}

type puxAddressParts struct {
	street, city, state, zip, country *string
}

func puxAddress(raw json.RawMessage) (puxAddressParts, bool) {
	var a struct {
		Street  string `json:"street"`
		City    string `json:"city"`
		Country string `json:"country"`
		Zip     string `json:"zip"`
		State   string `json:"state"`
	}
	// The address may be the field value itself or nested under "address".
	target := raw
	var wrap map[string]json.RawMessage
	if json.Unmarshal(raw, &wrap) == nil {
		if inner, ok := wrap["address"]; ok {
			target = inner
		}
	}
	if json.Unmarshal(target, &a) != nil {
		return puxAddressParts{}, false
	}
	return puxAddressParts{optStr(a.Street), optStr(a.City), optStr(a.State), optStr(a.Zip), optStr(a.Country)}, true
}

func puxMonthYear(raw json.RawMessage) (month, year string, ok bool) {
	var wrap map[string]json.RawMessage
	if json.Unmarshal(raw, &wrap) == nil {
		if inner, found := wrap["monthYear"]; found {
			return puxMonthYearRaw(inner)
		}
	}
	return puxMonthYearRaw(raw)
}

func puxMonthYearRaw(raw json.RawMessage) (month, year string, ok bool) {
	s, _, _ := puxRawString(raw)
	if s == "" {
		var n int
		if json.Unmarshal(raw, &n) == nil {
			s = strconv.Itoa(n)
		}
	}
	// YYYYMM
	if len(s) != 6 {
		return "", "", false
	}
	mm, y := s[4:], s[:4]
	if v, err := strconv.Atoi(mm); err == nil && v >= 1 && v <= 12 {
		return strconv.Itoa(v), y, true
	}
	return "", "", false
}

type puxSecField struct {
	section string
	field   puxField
}

func puxSSHKey(secFields []puxSecField, consumed map[int]bool) (*SSHKey, bool) {
	for i, sf := range secFields {
		var obj map[string]json.RawMessage
		if json.Unmarshal(sf.field.Value, &obj) != nil {
			continue
		}
		raw, ok := obj["sshKey"]
		if !ok {
			continue
		}
		var key struct {
			PrivateKey string `json:"privateKey"`
			Metadata   struct {
				PrivateKey  string `json:"privateKey"`
				PublicKey   string `json:"publicKey"`
				Fingerprint string `json:"fingerprint"`
			} `json:"metadata"`
		}
		if json.Unmarshal(raw, &key) != nil {
			continue
		}
		priv := key.PrivateKey
		if priv == "" {
			priv = key.Metadata.PrivateKey
		}
		if priv == "" {
			continue
		}
		consumed[i] = true
		return &SSHKey{PrivateKey: priv, PublicKey: key.Metadata.PublicKey, KeyFingerprint: key.Metadata.Fingerprint}, true
	}
	return nil, false
}

func nonEmpty(parts []string) []string {
	out := parts[:0]
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
