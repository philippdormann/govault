package totp

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
	"time"
)

// RFC 6238 SHA-1 vector at t=59s: truncated value 94287082.
func TestDigitsOneToTen(t *testing.T) {
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	for digits, want := range map[int]string{
		6:  "287082",
		7:  "4287082",
		8:  "94287082",
		9:  "094287082",
		10: "1094287082", // the full 31-bit truncation, no reduction left
	} {
		cfg, err := ParseTOTP("otpauth://totp/X?secret=" + secret + "&digits=" + itoa(digits))
		if err != nil {
			t.Fatalf("digits %d: %v", digits, err)
		}
		code, _, _, err := Generate(cfg, time.Unix(59, 0))
		if err != nil || code != want {
			t.Errorf("digits %d code = %q, %v; want %q", digits, code, err, want)
		}
	}
	for _, bad := range []string{"0", "11"} {
		if _, err := ParseTOTP("otpauth://totp/X?secret=" + secret + "&digits=" + bad); err == nil {
			t.Errorf("digits=%s accepted", bad)
		}
	}
}

func itoa(n int) string {
	if n < 10 {
		return string(rune('0' + n))
	}
	return string(rune('0'+n/10)) + string(rune('0'+n%10))
}

// RFC 4226 Appendix D, secret "12345678901234567890".
func TestHOTP(t *testing.T) {
	base := "otpauth://hotp/Example:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter="
	want := []string{"755224", "287082", "359152", "969429", "338314"}
	for counter, code := range want {
		cfg, err := ParseTOTP(base + itoa(counter))
		if err != nil {
			t.Fatal(err)
		}
		if !cfg.HOTP || cfg.Counter != uint64(counter) {
			t.Fatalf("counter %d: cfg = %+v", counter, cfg)
		}
		got, rem, period, err := Generate(cfg, time.Unix(1234567890, 0))
		if err != nil || got != code {
			t.Errorf("counter %d code = %q, %v; want %q", counter, got, err, code)
		}
		if rem != 0 || period != defaultPeriod {
			t.Errorf("counter %d rem/period = %d/%d, want 0/%d", counter, rem, period, defaultPeriod)
		}
	}
	advanced, err := AdvanceCounter(base + "2")
	if err != nil {
		t.Fatal(err)
	}
	q, _ := url.Parse(advanced)
	if got := q.Query().Get("counter"); got != "3" {
		t.Errorf("advanced counter = %q, want 3 (%s)", got, advanced)
	}
	if _, err := AdvanceCounter("otpauth://totp/X?secret=JBSWY3DPEHPK3PXP&counter=1"); err == nil {
		t.Error("AdvanceCounter accepted a TOTP URI")
	}
}

func TestMOTP(t *testing.T) {
	// Secret hex 0123456789abcdef, PIN 1234, at t=1_000_000_000 the period
	// index is 100000000; MD5("1000000000123456789abcdef1234")
	// = 5ed2dcf6… and the code is its first 6 hex characters.
	cfg, err := ParseTOTP("motp://0123456789abcdef?pin=1234")
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.MOTP || cfg.Period != 10 || cfg.Digits != 6 {
		t.Fatalf("cfg = %+v", cfg)
	}
	code, rem, period, err := Generate(cfg, time.Unix(1000000000, 0))
	if err != nil || code != "5ed2dc" {
		t.Errorf("code = %q, %v; want 5ed2dc", code, err)
	}
	if rem != 10 || period != 10 {
		t.Errorf("rem/period = %d/%d, want 10/10", rem, period)
	}
	// The otpauth form stores the same secret base32-encoded.
	cfg2, err := ParseTOTP("otpauth://motp/X?secret=AEAQCAIIDAOQ&pin=1234")
	if err != nil {
		t.Fatal(err)
	}
	if !cfg2.MOTP {
		t.Fatalf("otpauth motp cfg = %+v", cfg2)
	}
}

func migVarint(n uint64) []byte {
	var out []byte
	for {
		if n < 0x80 {
			return append(out, byte(n))
		}
		out = append(out, byte(n&0x7f)|0x80)
		n >>= 7
	}
}

func migField(num int, wire int, payload []byte) []byte {
	out := migVarint(uint64(num<<3 | wire))
	return append(out, payload...)
}

func migLenField(num int, data []byte) []byte {
	return append(migField(num, 2, migVarint(uint64(len(data)))), data...)
}

func migVarintField(num int, n uint64) []byte {
	return migField(num, 0, migVarint(n))
}

func TestMigrationURI(t *testing.T) {
	entry := migLenField(1, []byte("Hello"))
	entry = append(entry, migLenField(2, []byte("Issuer:alice@example.com"))...)
	entry = append(entry, migLenField(3, []byte("Issuer"))...)
	entry = append(entry, migVarintField(4, 1)...) // SHA1
	entry = append(entry, migVarintField(5, 1)...) // SIX
	entry = append(entry, migVarintField(6, 2)...) // TOTP
	payload := migLenField(1, entry)
	payload = append(payload, migVarintField(2, 1)...)
	payload = append(payload, migVarintField(3, 1)...)
	payload = append(payload, migVarintField(4, 0)...)
	payload = append(payload, migVarintField(5, 42)...)
	raw := "otpauth-migration://offline?data=" + url.QueryEscape(base64.StdEncoding.EncodeToString(payload))

	entries, err := ParseMigrationURI(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("entries = %d", len(entries))
	}
	e := entries[0]
	if string(e.Secret) != "Hello" || e.Name != "Issuer:alice@example.com" || e.Issuer != "Issuer" || e.Algorithm != "SHA1" || e.Digits != 6 || e.HOTP {
		t.Fatalf("entry = %+v", e)
	}
	uri, err := e.OTPAuthURI()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(uri, "secret=JBSWY3DP") || !strings.Contains(uri, "otpauth://totp/") {
		t.Errorf("uri = %s", uri)
	}
	cfg, err := ParseTOTP(raw)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.HOTP || cfg.Steam {
		t.Errorf("cfg = %+v", cfg)
	}
}

func TestMigrationRejectsMultiEntryForParse(t *testing.T) {
	entry := migLenField(1, []byte("Hello"))
	entry = append(entry, migLenField(2, []byte("a"))...)
	entry = append(entry, migVarintField(6, 1)...) // HOTP
	entry = append(entry, migVarintField(7, 5)...)
	payload := migLenField(1, entry)
	payload = append(payload, migLenField(1, entry)...)
	raw := "otpauth-migration://offline?data=" + url.QueryEscape(base64.StdEncoding.EncodeToString(payload))
	if _, err := ParseTOTP(raw); err == nil {
		t.Fatal("two-entry migration accepted by ParseTOTP")
	}
	entries, err := ParseMigrationURI(raw)
	if err != nil || len(entries) != 2 {
		t.Fatalf("entries = %v, %v", entries, err)
	}
	if !entries[0].HOTP || entries[0].Counter != 5 {
		t.Errorf("hotp entry = %+v", entries[0])
	}
}
