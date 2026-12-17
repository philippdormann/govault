package pgp

import (
	"crypto"
	"testing"
	"time"
)

// Public keys exported from throwaway GnuPG keys; the grips are the
// values GnuPG itself reports (gpg --list-secret-keys --with-colons,
// grp field), so they pin the libgcrypt keygrip definition.
const vecRSAArmor = `-----BEGIN PGP PUBLIC KEY BLOCK-----

mQENBGsjK5ABCACxuyAfPTjMkzMmNdE8Tmi197U/y3CqaoLGUamxRy+JSz3+tlsZ
hjmUmuFwFypcJvCIIZa5m7QZFiZccygHn7TVgGDWdyaAjTZAKiuXeynx/XNYTuBw
COu3X2WlgP0upGL80AkeYUdV0pyDxFzCq+VTVvUCHkQU00MAWXnb8i8gEu5/V3n9
baI2EXpLcJ06g5Zubo6Sn468Z2mZxUQ82tlT+qmAK94eNUsNHZKjVN2y9T5+XrKC
TMmtSJVj1++2Oc6oRbGNPQ3p0cq7QkyFLEwH7l6HKLQ0zFPs8i6TpTFfx/idgXmm
46/jNBoGdfWX/1GgzZXxi8Fr+Oi4ez2D3453ABEBAAG0GlJTQSBVc2VyIDxyc2FA
ZXhhbXBsZS5jb20+iQFtBBMBCABXFiEEuRR5NJbKZCozg9ow52BVYAVADbgFAmsj
K5AbFIAAAAAABAAObWFudTIsMi41KzEuMTIsMCwzAhsPBQsJCAcCAiICBhUKCQgL
AgQWAgMBAh4HAheAAAoJEOdgVWAFQA24BOUH/3tJ6mFgyYIys3Fs86UQRlyu+ZSX
fJDoAL3E0mlAK1L4QFDQo+Nki5VHyeNwUoZsFKgKkTZz4Lsx/pMTplYUm8ccDvBN
xQVSdWJjomIahxwrC7K8V8f95lPuFqru23GS+v4GjmYR2Mtiq00MWNsyotz3kw30
6sOzAZiMdxah7l7w7uyg4kAHiNeQVP9Z8D4d+BXmznvIX91w9l/2AJDMjwzHEReD
OwOTluSJHtTG+6DpjYxkUy7PGqNHnhyuhQ7gW4f2jdpHN+kbLWwUYDcsON41bQvp
NAQ/fEL7mtXXXX/8dyDwZH8I+uBha6Q8pwOhlp5PFeuoJHu5Fw5kS5BEoqU=
=lyHd
-----END PGP PUBLIC KEY BLOCK-----`

const vecEdArmor = `-----BEGIN PGP PUBLIC KEY BLOCK-----

mDMEayMriBYJKwYBBAHaRw8BAQdAHQSHIRdXMPm8eTyD4ras4vPQlD/SklM99sG8
PkUb+9O0HlByb2JlIFVzZXIgPHByb2JlQGV4YW1wbGUuY29tPoivBBMWCgBXFiEE
5dz+Zjr6DgyQY8BuXAZz4kgQz4IFAmsjK4gbFIAAAAAABAAObWFudTIsMi41KzEu
MTIsMCwzAhsDBQsJCAcCAiICBhUKCQgLAgQWAgMBAh4HAheAAAoJEFwGc+JIEM+C
tkoA/129Er/Xb/NjCBKwouPuSkyYc/5JJSKLgpl7931CxFePAP4i3J/S1yT2KsZo
nteTdBwu3MlNUGiYGceyPi+DkMGbBLg4BGsjK5ASCisGAQQBl1UBBQEBB0DQtJLD
35SzXf8NAjFxO3sEBGbdzJhphpJnq0fHJSBmVAMBCAeIlAQYFgoAPBYhBOXc/mY6
+g4MkGPAblwGc+JIEM+CBQJrIyuQGxSAAAAAAAQADm1hbnUyLDIuNSsxLjEyLDAs
MwIbDAAKCRBcBnPiSBDPgrDxAP0c6SXdiNZ5w5V4OHuDWzXk8UKB4va4mnJ/kzRB
qgI/jAD/ZfybGOefM5G5ufvBD2tJT3vELGKfPGpGkRKXVMgg6A8=
=V1ZQ
-----END PGP PUBLIC KEY BLOCK-----`

func TestKeygripVectors(t *testing.T) {
	rsaInfo, rsaEntity, err := ParseArmor(vecRSAArmor)
	if err != nil {
		t.Fatal(err)
	}
	grip, err := Keygrip(rsaEntity.PrimaryKey)
	if err != nil {
		t.Fatal(err)
	}
	if grip != "E11D61953B4ADFE5128CCB26E42C03D09A9D6431" {
		t.Fatalf("RSA keygrip = %s (fpr %s)", grip, rsaInfo.Fingerprint)
	}
	_, edEntity, err := ParseArmor(vecEdArmor)
	if err != nil {
		t.Fatal(err)
	}
	grip, err = Keygrip(edEntity.PrimaryKey)
	if err != nil {
		t.Fatal(err)
	}
	if grip != "483884E969CD35117CDA6AFB40E7F1FED0D3CA18" {
		t.Fatalf("Ed25519 keygrip = %s", grip)
	}
	// The cv25519 encryption subkey of the Ed25519 key.
	if len(edEntity.Subkeys) != 1 {
		t.Fatalf("subkeys = %d", len(edEntity.Subkeys))
	}
	grip, err = Keygrip(edEntity.Subkeys[0].PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if grip != "78F684B4CEE3C8DA0B4989E3AF12BE0B2AD92973" {
		t.Fatalf("cv25519 subkey keygrip = %s", grip)
	}
}

func TestOpsSignVerifyEncryptDecrypt(t *testing.T) {
	exp := time.Now().Add(365 * 24 * time.Hour)
	pub, priv, info, err := GenerateWithOptions(GenerateOptions{
		Name: "Jane Doe", Email: "jane@example.com", ExpiresAt: &exp, Passphrase: "pw12345",
	})
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("hello openpgp\nsecond line\n")

	// Detached sign (binary mode) and verify.
	sig, err := SignMessage(priv, "pw12345", msg, false)
	if err != nil {
		t.Fatal(err)
	}
	fpr, err := VerifySignature(pub, msg, []byte(sig), false)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if fpr != info.Fingerprint {
		t.Fatalf("signer = %s, want %s", fpr, info.Fingerprint)
	}
	if _, err := VerifySignature(pub, []byte("tampered"), []byte(sig), false); err == nil {
		t.Fatal("tampered message verified")
	}
	// Text mode round-trip (CRLF canonicalization on both sides).
	sigText, err := SignMessage(priv, "pw12345", msg, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySignature(pub, msg, []byte(sigText), true); err != nil {
		t.Fatalf("text verify: %v", err)
	}
	// Wrong passphrase refuses to sign.
	if _, err := SignMessage(priv, "wrong", msg, false); err == nil {
		t.Fatal("signed with wrong passphrase")
	}

	// Encrypt (unsigned, then signed) and decrypt.
	ct, err := EncryptMessage(pub, nil, msg, "", "")
	if err != nil {
		t.Fatal(err)
	}
	plain, signer, err := DecryptMessage(priv, "pw12345", []byte(ct))
	if err != nil {
		t.Fatal(err)
	}
	if string(plain) != string(msg) || signer != "" {
		t.Fatalf("decrypt = %q signer=%q", plain, signer)
	}
	ct2, err := EncryptMessage(pub, []string{info.Fingerprint}, msg, priv, "pw12345")
	if err != nil {
		t.Fatal(err)
	}
	plain, signer, err = DecryptMessage(priv, "pw12345", []byte(ct2))
	if err != nil {
		t.Fatal(err)
	}
	if string(plain) != string(msg) || signer != info.Fingerprint {
		t.Fatalf("signed decrypt = %q signer=%q", plain, signer)
	}
	// Fingerprint filter with an unknown recipient refuses.
	if _, err := EncryptMessage(pub, []string{"0000000000000000000000000000000000000000"}, msg, "", ""); err == nil {
		t.Fatal("encrypt accepted unknown recipient fingerprint")
	}
	// RSA key ops round-trip (exercises the RSA signer path).
	rsaPub, rsaPriv, rsaInfo, err := GenerateWithOptions(GenerateOptions{Name: "RSA", Algorithm: "rsa2048"})
	if err != nil {
		t.Fatal(err)
	}
	rsaSig, err := SignMessage(rsaPriv, "", msg, false)
	if err != nil {
		t.Fatal(err)
	}
	if fpr, err := VerifySignature(rsaPub, msg, []byte(rsaSig), false); err != nil || fpr != rsaInfo.Fingerprint {
		t.Fatalf("rsa verify = %s, %v", fpr, err)
	}
	rsaCt, err := EncryptMessage(rsaPub, nil, msg, "", "")
	if err != nil {
		t.Fatal(err)
	}
	rsaPlain, _, err := DecryptMessage(rsaPriv, "", []byte(rsaCt))
	if err != nil || string(rsaPlain) != string(msg) {
		t.Fatalf("rsa decrypt = %q, %v", rsaPlain, err)
	}
}

func TestSignDigestEd25519AndRSA(t *testing.T) {
	_, priv, _, err := Generate("Jane Doe", "jane@example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	entity, err := UnlockEntity(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	digest := make([]byte, 32)
	for i := range digest {
		digest[i] = byte(i)
	}
	sig, err := SignDigest(entity.PrivateKey, crypto.SHA256, digest)
	if err != nil {
		t.Fatal(err)
	}
	if sig.Algorithm != "eddsa" || len(sig.R) != 32 || len(sig.S) != 32 {
		t.Fatalf("digest sig = %+v", sig)
	}
	// RSA primary.
	_, rsaPriv, _, err := GenerateWithOptions(GenerateOptions{Name: "RSA", Algorithm: "rsa2048"})
	if err != nil {
		t.Fatal(err)
	}
	rsaEntity, err := UnlockEntity(rsaPriv, "")
	if err != nil {
		t.Fatal(err)
	}
	rsaSig, err := SignDigest(rsaEntity.PrivateKey, crypto.SHA256, digest)
	if err != nil {
		t.Fatal(err)
	}
	if rsaSig.Algorithm != "rsa" || len(rsaSig.Signature) != 256 {
		t.Fatalf("rsa digest sig = %+v", rsaSig)
	}
}
