package crypto

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"

	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/pbkdf2"
)

// SendSeedLength is the size of a send's seed: the part of the share link
// fragment, and the input to the derived send key.
const SendSeedLength = 16

// GenerateSendSeed returns a fresh random send seed.
func GenerateSendSeed() ([]byte, error) {
	seed := make([]byte, SendSeedLength)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	return seed, nil
}

// SendKeyFromSeed derives the 64-byte send key from a seed, exactly as
// Bitwarden clients do: HKDF-SHA256 with salt "bitwarden-send" and info
// "send". The derived key encrypts the send's name, notes, text and file
// name, and the file blob itself.
func SendKeyFromSeed(seed []byte) (*SymmetricKey, error) {
	if len(seed) != SendSeedLength {
		return nil, errors.New("crypto: invalid send seed length")
	}
	r := hkdf.New(sha256.New, seed, []byte("bitwarden-send"), []byte("send"))
	raw := make([]byte, 64)
	if _, err := r.Read(raw); err != nil {
		ZeroBytes(raw)
		return nil, err
	}
	defer ZeroBytes(raw)
	return SymmetricKeyFromBytes(raw)
}

// SendPasswordProof is the access proof for a password-protected send:
// base64(PBKDF2-SHA256(password, seed, 100000, 32)). The password does not
// encrypt anything; it only gates access.
func SendPasswordProof(password string, seed []byte) string {
	proof := pbkdf2.Key([]byte(password), seed, 100000, 32, sha256.New)
	defer ZeroBytes(proof)
	return base64.StdEncoding.EncodeToString(proof)
}

// SendURLKey renders a seed as the base64url fragment a send link carries.
func SendURLKey(seed []byte) string {
	return base64.RawURLEncoding.EncodeToString(seed)
}

// SendSeedFromURLKey parses a send link fragment back into a seed.
func SendSeedFromURLKey(key string) ([]byte, error) {
	seed, err := base64.RawURLEncoding.DecodeString(key)
	if err != nil {
		return nil, err
	}
	if len(seed) != SendSeedLength {
		ZeroBytes(seed)
		return nil, errors.New("crypto: invalid send seed length")
	}
	return seed, nil
}
