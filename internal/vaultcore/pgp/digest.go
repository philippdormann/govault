package pgp

import (
	"crypto"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"strings"

	pecdsa "github.com/ProtonMail/go-crypto/openpgp/ecdsa"
	ped25519 "github.com/ProtonMail/go-crypto/openpgp/ed25519"
	"github.com/ProtonMail/go-crypto/openpgp/ed448"
	"github.com/ProtonMail/go-crypto/openpgp/eddsa"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// DigestSignature is a signature over an already-computed digest, in
// the MPI pieces the GnuPG agent protocol returns. RSA uses Signature;
// DSA/ECDSA/EdDSA use R and S.
type DigestSignature struct {
	Algorithm string
	R, S      []byte
	Signature []byte
}

// SignDigest signs digest (the OpenPGP signature hash) with a private
// key packet, mirroring the library's own signature construction.
func SignDigest(priv *packet.PrivateKey, hash crypto.Hash, digest []byte) (*DigestSignature, error) {
	if priv == nil || priv.PrivateKey == nil {
		return nil, errors.New("pgp: no private key to sign with")
	}
	switch k := priv.PrivateKey.(type) {
	case *rsa.PrivateKey:
		sig, err := k.Sign(rand.Reader, digest, hash)
		if err != nil {
			return nil, err
		}
		return &DigestSignature{Algorithm: "rsa", Signature: trimLeadingZeros(sig)}, nil
	case *dsa.PrivateKey:
		d := digest
		if qSize := (k.Q.BitLen() + 7) / 8; len(d) > qSize {
			d = d[:qSize]
		}
		r, s, err := dsa.Sign(rand.Reader, k, d)
		if err != nil {
			return nil, err
		}
		return &DigestSignature{Algorithm: "dsa", R: r.Bytes(), S: s.Bytes()}, nil
	case ed25519.PrivateKey:
		sig := ed25519.Sign(k, digest)
		return &DigestSignature{Algorithm: "eddsa", R: sig[:32], S: sig[32:]}, nil
	case *ped25519.PrivateKey:
		sig := ed25519.Sign(ed25519.PrivateKey(k.Key), digest)
		return &DigestSignature{Algorithm: "eddsa", R: sig[:32], S: sig[32:]}, nil
	case *eddsa.PrivateKey:
		if strings.Contains(curveNameOf(k.PublicKey), "448") {
			return nil, errors.New("pgp: legacy Ed448 signing is not supported")
		}
		sig := ed25519.Sign(ed25519KeyFromSeedAndPub(k.D, k.PublicKey.X), digest)
		return &DigestSignature{Algorithm: "eddsa", R: sig[:32], S: sig[32:]}, nil
	case *ed448.PrivateKey:
		return nil, errors.New("pgp: Ed448 signing is not supported")
	case *pecdsa.PrivateKey:
		stdKey, err := stdECDSAKey(k)
		if err != nil {
			return nil, err
		}
		r, s, err := ecdsa.Sign(rand.Reader, stdKey, digest)
		if err != nil {
			return nil, err
		}
		return &DigestSignature{Algorithm: "ecdsa", R: r.Bytes(), S: s.Bytes()}, nil
	case *ecdsa.PrivateKey:
		r, s, err := ecdsa.Sign(rand.Reader, k, digest)
		if err != nil {
			return nil, err
		}
		return &DigestSignature{Algorithm: "ecdsa", R: r.Bytes(), S: s.Bytes()}, nil
	}
	return nil, errors.New("pgp: unsupported private key type for signing")
}

func ed25519KeyFromSeedAndPub(seed, pub []byte) ed25519.PrivateKey {
	key := make(ed25519.PrivateKey, 0, ed25519.PrivateKeySize)
	key = append(key, seed...)
	if len(key) == ed25519.SeedSize {
		key = append(key, pub...)
	}
	return key
}

func trimLeadingZeros(b []byte) []byte {
	for len(b) > 1 && b[0] == 0 {
		b = b[1:]
	}
	return b
}

// stdECDSAKey converts a ProtonMail ECDSA key on a NIST curve to its
// stdlib form. Brainpool keys have no stdlib curve and are refused.
func stdECDSAKey(k *pecdsa.PrivateKey) (*ecdsa.PrivateKey, error) {
	var curve elliptic.Curve
	switch strings.ToLower(strings.ReplaceAll(curveNameOf(k.PublicKey), "-", "")) {
	case "p256":
		curve = elliptic.P256()
	case "p384":
		curve = elliptic.P384()
	case "p521":
		curve = elliptic.P521()
	default:
		return nil, errors.New("pgp: unsupported ECDSA curve for signing")
	}
	return &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{Curve: curve, X: k.X, Y: k.Y},
		D:         k.D,
	}, nil
}
