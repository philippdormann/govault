package totp

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	defaultAlgorithm = "SHA1"
	defaultDigits    = 6
	defaultPeriod    = 30
	steamDigits      = 5
	steamAlphabet    = "23456789BCDFGHJKMNPQRTVWXY"
)

var (
	ErrInvalidTOTP      = errors.New("totp: invalid TOTP input")
	ErrInvalidSecret    = errors.New("totp: invalid Base32 secret")
	ErrUnsupportedParam = errors.New("totp: unsupported TOTP parameter")
)

type TOTPConfig struct {
	Secret    []byte
	Algorithm string
	Digits    int
	Period    int
	Steam     bool
	// HOTP is a counter-based code (otpauth://hotp/…): Generate uses
	// Counter instead of the time step, and returns no countdown.
	HOTP bool
	// Counter is the HOTP counter as stored in the otpauth URI. Showing a
	// code never advances it; a copy action rewrites the stored URI with
	// AdvanceCounter so the next code differs.
	Counter uint64
	// MOTP is a mobile-OTP code (motp://… or otpauth://motp/…): hex
	// digits of an MD5 over counter, secret and PIN every Period seconds.
	MOTP bool
	PIN  string
}

func ParseTOTP(raw string) (*TOTPConfig, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, ErrInvalidTOTP
	}

	lower := strings.ToLower(s)
	switch {
	case strings.HasPrefix(lower, "otpauth-migration://"):
		entries, err := ParseMigrationURI(s)
		if err != nil {
			return nil, err
		}
		if len(entries) != 1 {
			return nil, fmt.Errorf("%w: migration code holds %d accounts; import one at a time", ErrInvalidTOTP, len(entries))
		}
		cfg, err := entries[0].config()
		if err != nil {
			return nil, err
		}
		return cfg, nil

	case strings.HasPrefix(lower, "motp://"):
		return parseMOTPURI(s)

	case strings.HasPrefix(lower, "steam://"):
		secret, err := decodeBase32Secret(s[len("steam://"):])
		if err != nil {
			return nil, err
		}
		return &TOTPConfig{
			Secret:    secret,
			Algorithm: defaultAlgorithm,
			Digits:    steamDigits,
			Period:    defaultPeriod,
			Steam:     true,
		}, nil

	case strings.HasPrefix(lower, "otpauth://"):
		return parseOTPAuthURI(s)

	default:
		secret, err := decodeBase32Secret(s)
		if err != nil {
			return nil, err
		}
		return &TOTPConfig{
			Secret:    secret,
			Algorithm: defaultAlgorithm,
			Digits:    defaultDigits,
			Period:    defaultPeriod,
		}, nil
	}
}

func parseOTPAuthURI(raw string) (*TOTPConfig, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidTOTP, err)
	}
	kind := strings.ToLower(u.Host)
	if kind == "motp" {
		return parseOTPAuthMOTP(u)
	}
	if kind != "totp" && kind != "hotp" && kind != "steam" {
		return nil, fmt.Errorf("%w: unsupported otpauth type %q", ErrUnsupportedParam, u.Host)
	}

	q := u.Query()
	secret, err := decodeBase32Secret(q.Get("secret"))
	if err != nil {
		return nil, err
	}

	cfg := &TOTPConfig{
		Secret:    secret,
		Algorithm: defaultAlgorithm,
		Digits:    defaultDigits,
		Period:    defaultPeriod,
		HOTP:      kind == "hotp",
		Steam:     kind == "steam",
	}
	if cfg.HOTP {
		if c := strings.TrimSpace(q.Get("counter")); c != "" {
			n, err := strconv.ParseUint(c, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("%w: invalid counter %q", ErrInvalidTOTP, c)
			}
			cfg.Counter = n
		}
	}

	if alg := strings.ToUpper(strings.TrimSpace(q.Get("algorithm"))); alg != "" {
		if _, ok := hashFunc(alg); !ok {
			return nil, fmt.Errorf("%w: algorithm %q", ErrUnsupportedParam, alg)
		}
		cfg.Algorithm = alg
	}

	if cfg.Steam || strings.EqualFold(strings.TrimSpace(q.Get("encoder")), "steam") {
		cfg.Steam = true
		cfg.Digits = steamDigits
	}

	if d := strings.TrimSpace(q.Get("digits")); d != "" {
		digits, err := strconv.Atoi(d)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid digits %q", ErrInvalidTOTP, d)
		}
		if cfg.Steam {
			if digits != steamDigits {
				return nil, fmt.Errorf("%w: steam digits %d", ErrUnsupportedParam, digits)
			}
		} else if digits < 1 || digits > 10 {
			return nil, fmt.Errorf("%w: digits %d", ErrUnsupportedParam, digits)
		}
		cfg.Digits = digits
	}

	if p := strings.TrimSpace(q.Get("period")); p != "" {
		period, err := strconv.Atoi(p)
		if err != nil || period <= 0 {
			return nil, fmt.Errorf("%w: invalid period %q", ErrInvalidTOTP, p)
		}
		cfg.Period = period
	}

	return cfg, nil
}

func Generate(cfg *TOTPConfig, now time.Time) (string, int, int, error) {
	if cfg == nil || len(cfg.Secret) == 0 {
		return "", 0, 0, ErrInvalidSecret
	}
	if cfg.MOTP {
		return generateMOTP(cfg, now)
	}

	period := cfg.Period
	if period == 0 {
		period = defaultPeriod
	}
	if period < 0 {
		return "", 0, 0, fmt.Errorf("%w: period %d", ErrUnsupportedParam, period)
	}

	alg := strings.ToUpper(strings.TrimSpace(cfg.Algorithm))
	if alg == "" {
		alg = defaultAlgorithm
	}
	hFn, ok := hashFunc(alg)
	if !ok {
		return "", 0, 0, fmt.Errorf("%w: algorithm %q", ErrUnsupportedParam, alg)
	}

	unix := now.Unix()
	if unix < 0 {
		return "", 0, 0, fmt.Errorf("%w: negative timestamp", ErrInvalidTOTP)
	}

	var counter uint64
	remaining := 0
	if cfg.HOTP {
		counter = cfg.Counter
	} else {
		counter = uint64(unix / int64(period))
		remaining = period - int(unix%int64(period))
	}

	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)

	mac := hmac.New(hFn, cfg.Secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	truncated := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])

	if cfg.Steam {
		var out [steamDigits]byte
		v := truncated
		alphaLen := uint32(len(steamAlphabet))
		for i := range out {
			out[i] = steamAlphabet[v%alphaLen]
			v /= alphaLen
		}
		return string(out[:]), remaining, period, nil
	}

	digits := cfg.Digits
	if digits == 0 {
		digits = defaultDigits
	}
	if digits < 1 || digits > 10 {
		return "", 0, 0, fmt.Errorf("%w: digits %d", ErrUnsupportedParam, digits)
	}
	mod := uint64(1)
	for range digits {
		mod *= 10
	}

	return fmt.Sprintf("%0*d", digits, uint64(truncated)%mod), remaining, period, nil
}

// AdvanceCounter returns the stored otpauth URI with its HOTP counter
// incremented by one, for a copy action that consumed the current code.
// The stored value must be an otpauth://hotp/ URI.
func AdvanceCounter(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(u.Scheme, "otpauth") || !strings.EqualFold(u.Host, "hotp") {
		return "", fmt.Errorf("%w: not an HOTP URI", ErrInvalidTOTP)
	}
	q := u.Query()
	n, _ := strconv.ParseUint(strings.TrimSpace(q.Get("counter")), 10, 64)
	q.Set("counter", strconv.FormatUint(n+1, 10))
	u.RawQuery = q.Encode()
	return u.String(), nil
}

const motpDefaultPeriod = 10

// parseMOTPURI reads motp://<secret>?pin=…&period=…&digits=… as Aegis
// writes it (secret hex) plus the pin our vault storage needs. A secret
// that is not hex is read as base32.
func parseMOTPURI(raw string) (*TOTPConfig, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidTOTP, err)
	}
	secretText := strings.TrimSpace(u.Host + u.Path)
	secretText = strings.TrimPrefix(secretText, "/")
	secret, err := decodeMOTPSecret(secretText)
	if err != nil {
		return nil, err
	}
	return motpConfig(secret, u.Query())
}

func parseOTPAuthMOTP(u *url.URL) (*TOTPConfig, error) {
	secret, err := decodeBase32Secret(u.Query().Get("secret"))
	if err != nil {
		return nil, err
	}
	return motpConfig(secret, u.Query())
}

func motpConfig(secret []byte, q url.Values) (*TOTPConfig, error) {
	cfg := &TOTPConfig{
		Secret:    secret,
		Algorithm: defaultAlgorithm,
		Digits:    defaultDigits,
		Period:    motpDefaultPeriod,
		MOTP:      true,
		PIN:       strings.TrimSpace(q.Get("pin")),
	}
	if d := strings.TrimSpace(q.Get("digits")); d != "" {
		n, err := strconv.Atoi(d)
		if err != nil || n < 1 || n > 32 {
			return nil, fmt.Errorf("%w: digits %q", ErrInvalidTOTP, d)
		}
		cfg.Digits = n
	}
	if p := strings.TrimSpace(q.Get("period")); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("%w: invalid period %q", ErrInvalidTOTP, p)
		}
		cfg.Period = n
	}
	return cfg, nil
}

func decodeMOTPSecret(s string) ([]byte, error) {
	cleaned := strings.Join(strings.Fields(s), "")
	if cleaned == "" {
		return nil, ErrInvalidSecret
	}
	if b, err := hex.DecodeString(cleaned); err == nil && len(cleaned)%2 == 0 && isHexText(cleaned) {
		return b, nil
	}
	return decodeBase32Secret(cleaned)
}

func isHexText(s string) bool {
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return false
		}
	}
	return len(s) > 0
}

// generateMOTP is the mobile-OTP code: the first Digits hex characters of
// MD5(counter || hex(secret) || pin), counter being the period index.
func generateMOTP(cfg *TOTPConfig, now time.Time) (string, int, int, error) {
	period := cfg.Period
	if period == 0 {
		period = motpDefaultPeriod
	}
	if period <= 0 {
		return "", 0, 0, fmt.Errorf("%w: period %d", ErrUnsupportedParam, period)
	}
	unix := now.Unix()
	if unix < 0 {
		return "", 0, 0, fmt.Errorf("%w: negative timestamp", ErrInvalidTOTP)
	}
	counter := unix / int64(period)
	remaining := period - int(unix%int64(period))
	input := strconv.FormatInt(counter, 10) + hex.EncodeToString(cfg.Secret) + cfg.PIN
	sum := md5.Sum([]byte(input))
	digits := cfg.Digits
	if digits == 0 {
		digits = defaultDigits
	}
	if digits > 32 {
		digits = 32
	}
	return hex.EncodeToString(sum[:])[:digits], remaining, period, nil
}

// CodeAt is the code for the period containing t, without the countdown:
// the next code is CodeAt(cfg, now.Add(period)).
func CodeAt(cfg *TOTPConfig, t time.Time) (string, error) {
	code, _, _, err := Generate(cfg, t)
	return code, err
}

func decodeBase32Secret(raw string) ([]byte, error) {
	cleaned := strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\n', '\r', '-', '=':
			return -1
		default:
			return r
		}
	}, strings.ToUpper(raw))
	if cleaned == "" {
		return nil, ErrInvalidSecret
	}

	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(cleaned)
	if err != nil || len(secret) == 0 {
		return nil, ErrInvalidSecret
	}
	return secret, nil
}

func hashFunc(alg string) (func() hash.Hash, bool) {
	switch alg {
	case "SHA1":
		return sha1.New, true
	case "SHA256":
		return sha256.New, true
	case "SHA512":
		return sha512.New, true
	default:
		return nil, false
	}
}
