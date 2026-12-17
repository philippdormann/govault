package gen

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"strings"

	"golang.org/x/crypto/ssh"
)

type SSHKey struct {
	PrivateKey     string
	PublicKey      string
	KeyFingerprint string
}

func GenerateEd25519SSHKey(comment string) (SSHKey, error) {
	return GenerateEd25519SSHKeyWithPassphrase(comment, "")
}

// GenerateEd25519SSHKeyWithPassphrase generates an Ed25519 key, encrypted
// with passphrase when one is given.
func GenerateEd25519SSHKeyWithPassphrase(comment, passphrase string) (SSHKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return SSHKey{}, err
	}
	defer clear(priv)
	return sshKeyFromEd25519(priv, comment, passphrase)
}

func SSHKeyFromEd25519(priv ed25519.PrivateKey, comment string) (SSHKey, error) {
	return sshKeyFromEd25519(priv, comment, "")
}

func sshKeyFromEd25519(priv ed25519.PrivateKey, comment, passphrase string) (SSHKey, error) {
	var block *pem.Block
	var err error
	if passphrase != "" {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(priv, comment, []byte(passphrase))
	} else {
		block, err = ssh.MarshalPrivateKey(priv, comment)
	}
	if err != nil {
		return SSHKey{}, err
	}
	defer clear(block.Bytes)
	pub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		return SSHKey{}, err
	}
	return SSHKey{
		PrivateKey:     string(pem.EncodeToMemory(block)),
		PublicKey:      authorizedKey(pub, comment),
		KeyFingerprint: ssh.FingerprintSHA256(pub),
	}, nil
}

// IsEncryptedSSHPrivateKey reports whether pemText is a classic OpenSSH
// private key protected by a passphrase.
func IsEncryptedSSHPrivateKey(pemText string) bool {
	_, err := ssh.ParseRawPrivateKey([]byte(pemText))
	var missing *ssh.PassphraseMissingError
	return errors.As(err, &missing)
}

// UnlockSSHPrivateKey returns the PEM of a classic SSH private key, trying
// each candidate passphrase in order. An unencrypted key is returned
// unchanged. The second result is false when no candidate unlocks it
// (including composite keys, whose encrypted form stays unsupported).
func UnlockSSHPrivateKey(pemText string, candidates []string) (string, bool) {
	if _, err := ssh.ParseRawPrivateKey([]byte(pemText)); err == nil {
		return pemText, true
	}
	for _, pass := range candidates {
		if pass == "" {
			continue
		}
		raw, err := ssh.ParseRawPrivateKeyWithPassphrase([]byte(pemText), []byte(pass))
		if err != nil {
			continue
		}
		block, err := ssh.MarshalPrivateKey(raw, "")
		if err != nil {
			continue
		}
		out := string(pem.EncodeToMemory(block))
		clear(block.Bytes)
		return out, true
	}
	return "", false
}

// InspectSSHPrivateKeyWithPassphrase derives the public key and
// fingerprint of a passphrase-protected private key.
func InspectSSHPrivateKeyWithPassphrase(privateKey, passphrase, comment string) (SSHKey, error) {
	signer, err := ssh.ParsePrivateKeyWithPassphrase([]byte(privateKey), []byte(passphrase))
	if err != nil {
		return SSHKey{}, err
	}
	pub := signer.PublicKey()
	return SSHKey{
		PrivateKey:     privateKey,
		PublicKey:      authorizedKey(pub, comment),
		KeyFingerprint: ssh.FingerprintSHA256(pub),
	}, nil
}

// InspectSSHPrivateKey derives the public key and fingerprint of an unencrypted private key.
func InspectSSHPrivateKey(privateKey, comment string) (SSHKey, error) {
	signer, err := ssh.ParsePrivateKey([]byte(privateKey))
	if err != nil {
		if ck, cerr := ParseOpenSSHPrivateKey(privateKey); cerr == nil {
			defer ck.Wipe()
			return SSHKey{
				PrivateKey:     privateKey,
				PublicKey:      authorizedKey(ck, comment),
				KeyFingerprint: ssh.FingerprintSHA256(ck),
			}, nil
		}
		return SSHKey{}, err
	}
	pub := signer.PublicKey()
	return SSHKey{
		PrivateKey:     privateKey,
		PublicKey:      authorizedKey(pub, comment),
		KeyFingerprint: ssh.FingerprintSHA256(pub),
	}, nil
}

func authorizedKey(pub ssh.PublicKey, comment string) string {
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	if c := strings.TrimSpace(comment); c != "" {
		line += " " + c
	}
	return line
}
