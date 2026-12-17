package pgp

import (
	"bytes"
	"errors"
	"io"
	"strings"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
)

// SignMessage creates a detached armored signature over message with
// the key in privateArmor (unlocked with passphrase). textMode applies
// OpenPGP canonical text form.
func SignMessage(privateArmor, passphrase string, message []byte, textMode bool) (string, error) {
	entity, err := UnlockEntity(privateArmor, passphrase)
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	if textMode {
		err = openpgp.ArmoredDetachSignText(&buf, entity, bytes.NewReader(message), nil)
	} else {
		err = openpgp.ArmoredDetachSign(&buf, entity, bytes.NewReader(message), nil)
	}
	if err != nil {
		return "", err
	}
	return buf.String(), nil
}

// VerifySignature checks a detached signature (armored or binary)
// over message against the key in publicArmor and returns the primary
// fingerprint of the signing key. textMode canonicalizes message first.
func VerifySignature(publicArmor string, message, signature []byte, textMode bool) (string, error) {
	entities, err := readEntities(publicArmor)
	if err != nil {
		return "", err
	}
	data := message
	if textMode {
		data = canonicalText(message)
	}
	signer, err := openpgp.CheckDetachedSignature(openpgp.EntityList(entities), bytes.NewReader(data), bytes.NewReader(dearmorMaybe(signature)), nil)
	if err != nil {
		return "", err
	}
	return fingerprintHex(signer.PrimaryKey), nil
}

// EncryptMessage encrypts plaintext to the key in publicArmor (armored
// ciphertext out). When signWithArmor is set, the message is also
// signed with that key (unlocked with signPassphrase). Recipients are
// constrained to recipientFingerprints when non-empty (primary or
// subkey fingerprints, any case).
func EncryptMessage(publicArmor string, recipientFingerprints []string, plaintext []byte, signWithArmor, signPassphrase string) (string, error) {
	entities, err := readEntities(publicArmor)
	if err != nil {
		return "", err
	}
	if len(recipientFingerprints) > 0 {
		entities = filterEntities(entities, recipientFingerprints)
		if len(entities) == 0 {
			return "", errors.New("pgp: no recipient key matches the requested fingerprints")
		}
	}
	var signer *openpgp.Entity
	if strings.TrimSpace(signWithArmor) != "" {
		signer, err = UnlockEntity(signWithArmor, signPassphrase)
		if err != nil {
			return "", err
		}
	}
	var buf bytes.Buffer
	w, err := armor.Encode(&buf, openpgp.MessageType, nil)
	if err != nil {
		return "", err
	}
	plainWriter, err := openpgp.Encrypt(w, entities, signer, nil, nil)
	if err != nil {
		return "", err
	}
	if _, err := plainWriter.Write(plaintext); err != nil {
		return "", err
	}
	if err := plainWriter.Close(); err != nil {
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func filterEntities(entities []*openpgp.Entity, fingerprints []string) []*openpgp.Entity {
	want := map[string]bool{}
	for _, f := range fingerprints {
		want[strings.ToUpper(strings.ReplaceAll(f, " ", ""))] = true
	}
	matches := func(e *openpgp.Entity) bool {
		if want[fingerprintHex(e.PrimaryKey)] {
			return true
		}
		for _, sub := range e.Subkeys {
			if want[fingerprintHex(sub.PublicKey)] {
				return true
			}
		}
		return false
	}
	var out []*openpgp.Entity
	for _, e := range entities {
		if matches(e) {
			out = append(out, e)
		}
	}
	return out
}

// DecryptMessage decrypts an armored or binary OpenPGP message with
// the key in privateArmor (unlocked with passphrase). The signer's
// primary fingerprint is returned when the message is signed.
func DecryptMessage(privateArmor, passphrase string, ciphertext []byte) (plaintext []byte, signerFingerprint string, err error) {
	entity, err := UnlockEntity(privateArmor, passphrase)
	if err != nil {
		return nil, "", err
	}
	md, err := openpgp.ReadMessage(bytes.NewReader(dearmorMaybe(ciphertext)), openpgp.EntityList{entity}, nil, nil)
	if err != nil {
		return nil, "", err
	}
	plain, err := io.ReadAll(md.UnverifiedBody)
	if err != nil {
		return nil, "", err
	}
	if md.SignedBy != nil {
		signerFingerprint = fingerprintHex(md.SignedBy.PublicKey)
	}
	if md.SignatureError != nil {
		return nil, "", md.SignatureError
	}
	return plain, signerFingerprint, nil
}

// dearmorMaybe returns the body when data is an armor block, else data.
func dearmorMaybe(data []byte) []byte {
	trimmed := bytes.TrimSpace(data)
	if !bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) {
		return data
	}
	reader, err := armor.Decode(bytes.NewReader(trimmed))
	if err != nil {
		return data
	}
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(reader.Body); err != nil {
		return data
	}
	return buf.Bytes()
}

// canonicalText applies OpenPGP canonical text form (CRLF line endings,
// a bare CR swallowing the following octet's special meaning), exactly
// as the library's text hashing does.
func canonicalText(message []byte) []byte {
	var out bytes.Buffer
	state := 0
	start := 0
	for i, c := range message {
		switch state {
		case 0:
			if c == '\r' {
				state = 1
			} else if c == '\n' {
				out.Write(message[start:i])
				out.Write([]byte{'\r', '\n'})
				start = i + 1
			}
		case 1:
			state = 0
		}
	}
	out.Write(message[start:])
	return out.Bytes()
}
