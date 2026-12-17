package state

import (
	"slices"
	"strings"

	"golang.org/x/text/unicode/norm"

	"github.com/txchen/govault/internal/vaultcore/pgp"
	"github.com/txchen/govault/internal/vaultcore/uri"
)

type scoredSummary struct {
	summary CipherSummary
	score   int
}

// searchNames resolves the names qualifiers search by: folder, organization
// and collection names by ID, and the account's email.
type searchNames struct {
	folders     map[string]string
	orgs        map[string]string
	collections map[string]string
	account     string
}

// searchCiphers lists the ciphers filter selects that match query. hidden
// reports an item whose passwords the user may not see, which search
// treats as the detail view does: nothing it hides can be found.
func searchCiphers(ciphers map[string]*Cipher, query string, filter SearchFilter, hidden func(*Cipher) bool) []CipherSummary {
	return searchCiphersNamed(ciphers, query, filter, hidden, searchNames{})
}

func searchCiphersNamed(ciphers map[string]*Cipher, query string, filter SearchFilter, hidden func(*Cipher) bool, names searchNames) []CipherSummary {
	terms := parseSearchQuery(query)
	var matches []scoredSummary

	for _, c := range ciphers {
		if !matchesFilter(c, filter) {
			continue
		}
		summary := summarizeCipher(c)
		if len(terms) == 0 {
			matches = append(matches, scoredSummary{summary: summary, score: 0})
			continue
		}
		fields := buildSearchFields(c, summary, hidden(c), names)
		if score, ok := matchSearchTerms(fields, terms); ok {
			matches = append(matches, scoredSummary{summary: summary, score: score})
		}
	}

	slices.SortFunc(matches, func(a, b scoredSummary) int {
		if a.score != b.score {
			return b.score - a.score
		}
		return strings.Compare(strings.ToLower(a.summary.Name), strings.ToLower(a.summary.Name))
	})

	out := make([]CipherSummary, len(matches))
	for i, m := range matches {
		out[i] = m.summary
	}
	return out
}

func matchesFilter(c *Cipher, filter SearchFilter) bool {
	isDeleted := c.DeletedDate != nil
	if filter.Category == FilterTrash {
		return isDeleted
	}
	if isDeleted {
		return false
	}
	isArchived := c.ArchivedDate != nil
	if filter.Category == FilterArchive {
		return isArchived
	}
	if isArchived {
		return false
	}

	if filter.Type != nil && c.Type != *filter.Type {
		return false
	}
	if filter.OrganizationID != "" && (c.OrganizationID == nil || *c.OrganizationID != filter.OrganizationID) {
		return false
	}
	if filter.CollectionID != "" && !slices.Contains(c.CollectionIDs, filter.CollectionID) {
		return false
	}
	if filter.FolderID != "" {
		return c.FolderID != nil && *c.FolderID == filter.FolderID
	}

	switch filter.Category {
	case FilterFavorites:
		return c.Favorite
	case FilterNoFolder:
		return c.FolderID == nil || *c.FolderID == ""
	default:
		return true
	}
}

// fieldHidden is the custom field type whose value an item that hides
// passwords does not show.
const fieldHidden = 1

// searchTerm is one term of a search query: a plain word or quoted phrase,
// optionally restricted to a field by a qualifier (`note:…`), optionally
// negated with a leading `-`.
type searchTerm struct {
	neg       bool
	qualifier string // canonical qualifier, "" for plain terms
	value     string
	phrase    bool
}

// knownQualifiers maps a qualifier as typed (lowercase) to the search-field
// tag it restricts matching to.
var knownQualifiers = map[string]string{
	"title":        "title",
	"name":         "title",
	"username":     "username",
	"email":        "email",
	"url":          "url",
	"domain":       "domain",
	"host":         "domain",
	"note":         "note",
	"notes":        "note",
	"field":        "fieldvalue",
	"attachment":   "attachment",
	"passkey":      "passkey",
	"ssh":          "ssh",
	"gpg":          "gpg",
	"password":     "password",
	"card-number":  "cardnumber",
	"card-brand":   "cardbrand",
	"bank":         "bank",
	"license":      "license",
	"passport":     "passport",
	"account":      "account",
	"folder":       "folder",
	"tag":          "tag",
	"organization": "organization",
	"org":          "organization",
	"collection":   "collection",
}

// parseSearchQuery splits a query into terms. Words combine with AND;
// `"quoted phrases"` match as phrases; `-word` excludes; `qualifier:value`
// (value optionally quoted) searches one field. An unknown qualifier is
// plain text: `type:login` searches the words "type" and "login".
func parseSearchQuery(query string) []searchTerm {
	var terms []searchTerm
	s := query
	for {
		s = strings.TrimLeft(s, " \t")
		if s == "" {
			return terms
		}
		neg := false
		if strings.HasPrefix(s, "-") && len(s) > 1 && s[1] != ' ' && s[1] != '\t' {
			neg = true
			s = s[1:]
		}
		// Quoted phrase, no qualifier.
		if strings.HasPrefix(s, `"`) {
			end := strings.IndexByte(s[1:], '"')
			var val string
			if end < 0 {
				val = s[1:]
				s = ""
			} else {
				val = s[1 : 1+end]
				s = s[1+end+1:]
			}
			if val != "" {
				terms = append(terms, searchTerm{neg: neg, value: val, phrase: true})
			}
			continue
		}
		// One token, possibly qualifier:"quoted value".
		token, rest := readSearchToken(s)
		s = rest
		if token == "" {
			continue
		}
		terms = append(terms, searchTokenTerms(token, neg)...)
	}
}

// readSearchToken reads one whitespace-delimited token, keeping a quoted
// qualifier value (`note:"shared access"`) together.
func readSearchToken(s string) (string, string) {
	i := 0
	for i < len(s) && s[i] != ' ' && s[i] != '\t' {
		if s[i] == '"' && i > 0 && s[i-1] == ':' {
			// Quoted qualifier value: consume through the closing quote.
			j := i + 1
			for j < len(s) && s[j] != '"' {
				j++
			}
			if j < len(s) {
				j++
			}
			return s[:j], s[j:]
		}
		i++
	}
	return s[:i], s[i:]
}

func searchTokenTerms(token string, neg bool) []searchTerm {
	idx := strings.IndexByte(token, ':')
	if idx > 0 {
		prefix := strings.ToLower(token[:idx])
		if isQualifierWord(prefix) {
			value := token[idx+1:]
			phrase := false
			if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
				value = value[1 : len(value)-1]
				phrase = true
			}
			if tag, known := knownQualifiers[prefix]; known {
				if value == "" {
					return nil
				}
				return []searchTerm{{neg: neg, qualifier: tag, value: value, phrase: phrase}}
			}
			// Unknown qualifier: plain text, two words. URLs keep their
			// colon because "://" is never a qualifier word.
			if value != "" && !strings.Contains(token, "://") {
				return []searchTerm{
					{neg: neg, value: prefix},
					{neg: neg, value: value, phrase: phrase},
				}
			}
		}
	}
	return []searchTerm{{neg: neg, value: token}}
}

func isQualifierWord(s string) bool {
	if len(s) < 2 {
		return false
	}
	for _, r := range s {
		if (r < 'a' || r > 'z') && r != '-' {
			return false
		}
	}
	return true
}

// searchField is one searchable value of an item. qual is its tag (see
// knownQualifiers values, plus "subtitle"/"fieldname" which only plain
// terms reach). fold requests accent-insensitive matching: GoVault folds
// text fields but keeps accents in usernames, emails and URLs.
type searchField struct {
	qual   string
	text   string
	fold   bool
	weight int
}

// buildSearchFields collects the searchable values of c. Passwords, TOTP
// secrets, SSH private keys and passkey key material are never included
// for plain terms; the password:/card-number: qualifier fields are added
// only when the rules for those qualifiers allow searching them (never for
// items whose passwords are hidden, and not for auth-reprompt items).
func buildSearchFields(c *Cipher, summary CipherSummary, hidesPasswords bool, names searchNames) []searchField {
	var fields []searchField
	add := func(qual, text string, fold bool, weight int) {
		if strings.TrimSpace(text) != "" {
			fields = append(fields, searchField{qual: qual, text: text, fold: fold, weight: weight})
		}
	}

	add("title", summary.Name, true, 10)
	add("subtitle", summary.Subtitle, false, 6)
	if c.Login != nil {
		add("username", c.Login.Username, false, 6)
		if strings.Contains(c.Login.Username, "@") {
			add("email", c.Login.Username, false, 6)
		}
		for _, u := range c.Login.URIs {
			add("url", u.URI, false, 5)
			add("domain", uri.Hostname(u.URI), false, 5)
			add("domain", uri.Domain(u.URI), false, 5)
		}
		for _, p := range c.Login.Fido2Credentials {
			add("domain", p.RpID, false, 4)
			add("passkey", p.RpID, false, 4)
			add("passkey", p.UserName, true, 4)
			add("passkey", p.RpName, true, 4)
		}
		if c.Login.Password != "" && !hidesPasswords && c.Reprompt == 0 {
			add("password", c.Login.Password, false, 8)
		}
	}
	add("note", c.Notes, true, 2)
	for _, f := range c.Fields {
		add("fieldname", f.Name, true, 3)
		hiddenField := f.Type == fieldHidden && hidesPasswords
		// A GPG key's own passphrase is a search oracle for the key
		// password; never index its value.
		if f.Name == pgp.FieldPassphrase {
			continue
		}
		if !hiddenField {
			add("fieldvalue", f.Value, true, 3)
		}
		if strings.EqualFold(f.Name, "Tag") && !hiddenField {
			add("tag", f.Value, true, 4)
		}
		if pgp.IsGPGFieldName(f.Name) && !hiddenField {
			add("gpg", f.Value, false, 3)
		}
	}
	for _, a := range c.Attachments {
		add("attachment", a.FileName, true, 4)
	}
	if k := c.Card; k != nil {
		add("cardbrand", k.Brand, true, 4)
		add("plain", k.Brand, true, 4)
		add("plain", k.CardholderName, true, 4)
		add("plain", k.Number, false, 4)
		add("plain", k.Code, false, 4)
		if c.Reprompt == 0 {
			add("cardnumber", k.Number, false, 4)
		}
	}
	if k := c.SSHKey; k != nil {
		add("ssh", k.KeyFingerprint, false, 4)
		add("plain", k.KeyFingerprint, false, 4)
		add("ssh", k.PublicKey, false, 3)
	}
	if IsGPGItem(c) {
		if info, ok := GPGInfo(c); ok {
			add("gpg", info.Fingerprint, false, 4)
			add("plain", info.Fingerprint, false, 4)
			add("gpg", info.KeyID, false, 3)
			for _, em := range info.Emails {
				add("gpg", em, false, 4)
				add("email", em, false, 4)
			}
			for _, uid := range info.UserIDs {
				add("gpg", uid, true, 3)
			}
			for _, sub := range info.Subkeys {
				add("gpg", sub.Fingerprint, false, 3)
				add("gpg", sub.KeyID, false, 3)
			}
		}
	}
	if i := c.Identity; i != nil {
		plain := func(v string, w int) { add("plain", v, true, w) }
		add("username", i.Username, false, 4)
		add("email", i.Email, false, 4)
		add("plain", strings.Join(strings.Fields(i.FirstName+" "+i.MiddleName+" "+i.LastName), " "), true, 5)
		for _, v := range []string{i.Title, i.Address1, i.Address2, i.Address3, i.City, i.State, i.PostalCode, i.Country,
			i.Company, i.Email, i.Phone, i.SSN, i.Username, i.PassportNumber, i.LicenseNumber} {
			plain(v, 4)
		}
	}
	if b := c.BankAccount; b != nil {
		for _, v := range []string{b.BankName, b.NameOnAccount, b.AccountType, b.RoutingNumber, b.BranchNumber, b.BankContactPhone} {
			add("bank", v, true, 4)
			add("plain", v, true, 4)
		}
		for _, v := range []string{b.AccountNumber, b.SwiftCode, b.IBAN} {
			add("plain", v, false, 4)
			if c.Reprompt == 0 {
				add("bank", v, false, 4)
			}
		}
		add("plain", b.Pin, false, 4)
	}
	if l := c.DriversLicense; l != nil {
		name := strings.Join(strings.Fields(l.FirstName+" "+l.MiddleName+" "+l.LastName), " ")
		add("license", name, true, 5)
		add("plain", name, true, 5)
		for _, v := range []string{l.IssuingCountry, l.IssuingState, l.IssuingAuthority, l.LicenseClass} {
			add("license", v, true, 4)
			add("plain", v, true, 4)
		}
		add("plain", l.LicenseNumber, false, 4)
		if c.Reprompt == 0 {
			add("license", l.LicenseNumber, false, 4)
		}
		for _, v := range []string{l.DateOfBirth, l.IssueDate, l.ExpirationDate} {
			add("plain", v, false, 4)
		}
	}
	if p := c.Passport; p != nil {
		name := strings.Join(strings.Fields(p.GivenName+" "+p.Surname), " ")
		add("passport", name, true, 5)
		add("plain", name, true, 5)
		for _, v := range []string{p.Sex, p.BirthPlace, p.Nationality, p.IssuingCountry, p.PassportType, p.IssuingAuthority} {
			add("passport", v, true, 4)
			add("plain", v, true, 4)
		}
		add("plain", p.PassportNumber, false, 4)
		add("plain", p.NationalIdentificationNumber, false, 4)
		if c.Reprompt == 0 {
			add("passport", p.PassportNumber, false, 4)
			add("passport", p.NationalIdentificationNumber, false, 4)
		}
		for _, v := range []string{p.DateOfBirth, p.IssueDate, p.ExpirationDate} {
			add("plain", v, false, 4)
		}
	}
	if c.FolderID != nil && *c.FolderID != "" {
		add("folder", names.folders[*c.FolderID], true, 4)
	}
	if c.OrganizationID != nil && *c.OrganizationID != "" {
		add("organization", names.orgs[*c.OrganizationID], true, 4)
	}
	for _, id := range c.CollectionIDs {
		add("collection", names.collections[id], true, 4)
	}
	add("account", names.account, false, 4)
	return fields
}

// matchSearchTerms reports whether every positive term matches some field
// and no negative term matches, with the summed best score per term.
func matchSearchTerms(fields []searchField, terms []searchTerm) (int, bool) {
	total := 0
	for _, t := range terms {
		best := termScore(fields, t)
		if t.neg {
			if best > 0 {
				return 0, false
			}
			continue
		}
		if best == 0 {
			return 0, false
		}
		total += best
	}
	return total, true
}

func termScore(fields []searchField, t searchTerm) int {
	best := 0
	for _, f := range fields {
		if t.qualifier == "" && (f.qual == "password" || f.qual == "cardnumber") {
			// Plain terms never search passwords or card numbers; those
			// are reachable only through their qualifiers.
			continue
		}
		if t.qualifier != "" && f.qual != t.qualifier {
			// The field: qualifier searches names and values.
			if !(t.qualifier == "fieldvalue" && f.qual == "fieldname") {
				continue
			}
		}
		s := matchTerm(f, t)
		if s > 0 {
			if v := s * f.weight; v > best {
				best = v
			}
		}
	}
	return best
}

func matchTerm(f searchField, t searchTerm) int {
	if t.phrase {
		return phraseScore(phraseNorm(f.text), phraseNorm(t.value))
	}
	needle := strings.ToLower(t.value)
	haystack := strings.ToLower(f.text)
	if f.fold {
		needle = foldAccents(needle)
		haystack = foldAccents(haystack)
	}
	return matchScore(haystack, needle)
}

// foldAccents removes combining diacritical marks, as bw's
// normalizeSearchQuery does.
func foldAccents(s string) string {
	decomposed := norm.NFD.String(s)
	return strings.Map(func(r rune) rune {
		if r >= 0x300 && r <= 0x36f {
			return -1
		}
		return r
	}, decomposed)
}

// phraseNorm folds accents and collapses every run of non-alphanumerics to
// one space, so "example team" matches "Example-Team".
func phraseNorm(s string) string {
	s = foldAccents(strings.ToLower(s))
	var b strings.Builder
	space := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			space = false
		} else if !space && b.Len() > 0 {
			b.WriteByte(' ')
			space = true
		}
	}
	return strings.TrimSpace(b.String())
}

func phraseScore(haystack, needle string) int {
	if needle == "" {
		return 0
	}
	switch {
	case haystack == needle:
		return 100
	case strings.HasPrefix(haystack, needle):
		return 80
	case strings.Contains(haystack, needle):
		return 60
	}
	return 0
}

func matchScore(haystack, needle string) int {
	if haystack == needle {
		return 100
	}
	if strings.HasPrefix(haystack, needle) {
		return 80
	}
	if strings.Contains(haystack, needle) {
		return 60
	}
	if isSubsequence(haystack, needle) {
		return 30
	}
	return 0
}

func isSubsequence(haystack, needle string) bool {
	hi := 0
	for ni := 0; ni < len(needle); ni++ {
		idx := strings.IndexByte(haystack[hi:], needle[ni])
		if idx < 0 {
			return false
		}
		hi += idx + 1
	}
	return true
}
