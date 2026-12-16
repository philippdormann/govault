package totp

import (
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// MigrationEntry is one account inside a Google Authenticator export
// (otpauth-migration://…). The wire format is protobuf; it is parsed by
// hand below, skipping unknown fields by wire type.
type MigrationEntry struct {
	Secret    []byte // raw secret bytes
	Name      string // account name, may be "Issuer:account"
	Issuer    string
	Algorithm string // SHA1, SHA256, SHA512 or MD5
	Digits    int    // 6 or 8 (0 when unspecified)
	HOTP      bool
	Counter   uint64
}

var errBadMigration = errors.New("totp: invalid migration payload")

// ParseMigrationURI reads an otpauth-migration://offline?data=… URI and
// returns every account it holds.
func ParseMigrationURI(raw string) ([]MigrationEntry, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(u.Scheme, "otpauth-migration") {
		return nil, fmt.Errorf("%w: not a migration URI", ErrInvalidTOTP)
	}
	data := strings.ReplaceAll(u.Query().Get("data"), " ", "+")
	if data == "" {
		return nil, errBadMigration
	}
	payload, err := decodeMigrationBase64(data)
	if err != nil {
		return nil, errBadMigration
	}
	var entries []MigrationEntry
	for len(payload) > 0 {
		field, wire, rest, err := readTag(payload)
		if err != nil {
			return nil, errBadMigration
		}
		payload = rest
		switch {
		case field == 1 && wire == 2:
			var body []byte
			body, payload, err = readBytes(payload)
			if err != nil {
				return nil, errBadMigration
			}
			entry, err := parseMigrationEntry(body)
			if err != nil {
				return nil, errBadMigration
			}
			entries = append(entries, entry)
		default:
			payload, err = skipField(payload, wire)
			if err != nil {
				return nil, errBadMigration
			}
		}
	}
	if len(entries) == 0 {
		return nil, errBadMigration
	}
	return entries, nil
}

func decodeMigrationBase64(s string) ([]byte, error) {
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	padded := s
	if rem := len(padded) % 4; rem != 0 {
		padded += strings.Repeat("=", 4-rem)
	}
	if b, err := base64.StdEncoding.DecodeString(padded); err == nil {
		return b, nil
	}
	return base64.RawURLEncoding.DecodeString(s)
}

func parseMigrationEntry(body []byte) (MigrationEntry, error) {
	e := MigrationEntry{Algorithm: "SHA1", Digits: 6}
	for len(body) > 0 {
		field, wire, rest, err := readTag(body)
		if err != nil {
			return e, err
		}
		body = rest
		switch field {
		case 1:
			if wire != 2 {
				body, err = skipField(body, wire)
				continue
			}
			e.Secret, body, err = readBytes(body)
		case 2:
			if wire != 2 {
				body, err = skipField(body, wire)
				continue
			}
			var b []byte
			b, body, err = readBytes(body)
			e.Name = string(b)
		case 3:
			if wire != 2 {
				body, err = skipField(body, wire)
				continue
			}
			var b []byte
			b, body, err = readBytes(body)
			e.Issuer = string(b)
		case 4:
			var n uint64
			n, body, err = readVarint(body, wire)
			e.Algorithm = migrationAlgorithm(n)
		case 5:
			var n uint64
			n, body, err = readVarint(body, wire)
			switch n {
			case 2:
				e.Digits = 8
			default:
				e.Digits = 6
			}
		case 6:
			var n uint64
			n, body, err = readVarint(body, wire)
			e.HOTP = n == 1
		case 7:
			e.Counter, body, err = readVarint(body, wire)
		default:
			_, body, err = readVarint(body, wire)
			if err == nil {
				body, err = skipField(body, wire)
			}
		}
		if err != nil {
			return e, err
		}
	}
	if len(e.Secret) == 0 {
		return e, errBadMigration
	}
	return e, nil
}

func migrationAlgorithm(n uint64) string {
	switch n {
	case 2:
		return "SHA256"
	case 3:
		return "SHA512"
	case 4:
		return "MD5"
	default:
		return "SHA1"
	}
}

func readTag(b []byte) (field int, wire int, rest []byte, err error) {
	n, rest2, err := readVarintRaw(b)
	if err != nil {
		return 0, 0, nil, err
	}
	field = int(n >> 3)
	wire = int(n & 7)
	if field == 0 {
		return 0, 0, nil, errBadMigration
	}
	return field, wire, rest2, nil
}

func readVarint(b []byte, wire int) (uint64, []byte, error) {
	if wire != 0 {
		return 0, nil, errBadMigration
	}
	return readVarintRaw(b)
}

func readVarintRaw(b []byte) (uint64, []byte, error) {
	var n uint64
	for i := 0; i < len(b) && i < 10; i++ {
		n |= uint64(b[i]&0x7f) << (7 * i)
		if b[i]&0x80 == 0 {
			return n, b[i+1:], nil
		}
	}
	return 0, nil, errBadMigration
}

func readBytes(b []byte) ([]byte, []byte, error) {
	n, rest, err := readVarintRaw(b)
	if err != nil {
		return nil, nil, err
	}
	if uint64(len(rest)) < n {
		return nil, nil, errBadMigration
	}
	return rest[:n], rest[n:], nil
}

func skipField(b []byte, wire int) ([]byte, error) {
	switch wire {
	case 0:
		_, rest, err := readVarintRaw(b)
		return rest, err
	case 1:
		if len(b) < 8 {
			return nil, errBadMigration
		}
		return b[8:], nil
	case 2:
		_, rest, err := readBytes(b)
		return rest, err
	case 5:
		if len(b) < 4 {
			return nil, errBadMigration
		}
		return b[4:], nil
	}
	return nil, errBadMigration
}

// config is the entry as a TOTPConfig.
func (e MigrationEntry) config() (*TOTPConfig, error) {
	if e.Algorithm == "MD5" {
		return nil, fmt.Errorf("%w: MD5 migration entries are not supported", ErrUnsupportedParam)
	}
	cfg := &TOTPConfig{
		Secret:    e.Secret,
		Algorithm: e.Algorithm,
		Digits:    e.Digits,
		Period:    defaultPeriod,
		HOTP:      e.HOTP,
		Counter:   e.Counter,
	}
	if cfg.Digits == 0 {
		cfg.Digits = defaultDigits
	}
	return cfg, nil
}

// OTPAuthURI renders the entry as the otpauth URI a login item stores.
func (e MigrationEntry) OTPAuthURI() (string, error) {
	if _, err := e.config(); err != nil {
		return "", err
	}
	issuer, account := e.Issuer, e.Name
	if issuer == "" {
		if before, after, found := strings.Cut(e.Name, ":"); found {
			issuer, account = before, after
		}
	}
	label := account
	if issuer != "" && account != "" {
		label = issuer + ":" + account
	}
	if label == "" {
		label = "totp"
	}
	parts := strings.SplitN(label, ":", 2)
	for i, part := range parts {
		parts[i] = url.PathEscape(part)
	}
	kind := "totp"
	if e.HOTP {
		kind = "hotp"
	}
	q := url.Values{}
	q.Set("secret", base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(e.Secret))
	if issuer != "" {
		q.Set("issuer", issuer)
	}
	if e.Algorithm != "" && e.Algorithm != "SHA1" {
		q.Set("algorithm", e.Algorithm)
	}
	digits := e.Digits
	if digits == 0 {
		digits = defaultDigits
	}
	if digits != defaultDigits {
		q.Set("digits", fmt.Sprint(digits))
	}
	if e.HOTP {
		q.Set("counter", fmt.Sprint(e.Counter))
	}
	return "otpauth://" + kind + "/" + strings.Join(parts, ":") + "?" + q.Encode(), nil
}
