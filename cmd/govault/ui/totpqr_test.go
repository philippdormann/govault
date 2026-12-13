package ui

import (
	"bytes"
	"image/png"
	"testing"
	"time"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"
	"github.com/txchen/govault/internal/vaultcore/state"
)

// The QR code shown for a TOTP secret decodes back to its provisioning URI.
func TestTotpQRCodePNGDecodes(t *testing.T) {
	uri := "otpauth://totp/GitHub:alice@example.com?issuer=GitHub&secret=JBSWY3DPEHPK3PXP"
	data := totpQRCodePNG(uri)
	if len(data) == 0 {
		t.Fatal("no PNG")
	}
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("decode PNG: %v", err)
	}
	src := gozxing.NewLuminanceSourceFromImage(img)
	bmp, err := gozxing.NewBinaryBitmap(gozxing.NewHybridBinarizer(src))
	if err != nil {
		t.Fatalf("bitmap: %v", err)
	}
	res, err := qrcode.NewQRCodeReader().Decode(bmp, nil)
	if err != nil {
		t.Fatalf("decode QR: %v", err)
	}
	if res.GetText() != uri {
		t.Fatalf("QR text = %q, want %q", res.GetText(), uri)
	}
}

func TestTotpQRDetailFlow(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	app, m, root := startSecurityApp(t, svc, PlatformHooks{})

	app.Post(func() { m.SelectCipher(root, "c-github") })
	app.WaitFor("id:detail-totp-section", 2*time.Second)
	app.Press("id:detail-show-totp-qr")
	app.WaitFor("id:detail-totp-qr", 2*time.Second)
	app.WaitUntil(2*time.Second, func() bool { return m.TOTPQRID.Get() == "c-github" })

	// Selecting another item hides the QR code.
	app.Post(func() { m.SelectCipher(root, "c-note") })
	app.WaitUntil(2*time.Second, func() bool { return m.TOTPQRID.Get() == "" })
}

func TestTotpQRBehindReprompt(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	svc.ciphers["c-github"].Reprompt = 1
	app, m, root := startSecurityApp(t, svc, PlatformHooks{})

	app.Post(func() { m.SelectCipher(root, "c-github") })
	app.WaitFor("id:detail-totp-section", 2*time.Second)
	app.Press("id:detail-show-totp-qr")
	app.WaitUntil(2*time.Second, func() bool { return m.Reprompt.Get().Open })
	if app.Exists("id:detail-totp-qr") {
		t.Fatal("QR code shown before reprompt")
	}
	verifyReprompt(app, m)
	app.WaitFor("id:detail-totp-qr", 2*time.Second)
	app.WaitUntil(2*time.Second, func() bool { return m.TOTPQRID.Get() == "c-github" })
}
