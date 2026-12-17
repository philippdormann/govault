package pgpagent

import (
	"crypto/rsa"
	"errors"
	"math/big"

	"github.com/ProtonMail/go-crypto/openpgp/ecdh"
	"github.com/ProtonMail/go-crypto/openpgp/x25519"
	"github.com/txchen/govault/internal/vaultcore/pgp"
)

// decryptEncVal recovers the session-key value from a GnuPG agent
// enc-val S-expression for the selected key, mirroring what gpg-agent
// returns: for RSA the raw decrypted MPI, for ECDH the session key
// block re-padded to 40 bytes (the length ECDH encryption pads to).
func decryptEncVal(gk gripKey, encVal []byte) ([]byte, error) {
	root, err := parseSexp(encVal)
	if err != nil {
		return nil, err
	}
	if !root.isList() || len(root.list) < 2 {
		return nil, errors.New("pgpagent: malformed enc-val")
	}
	algoNode := root.list[1]
	if !algoNode.isList() || len(algoNode.list) == 0 {
		return nil, errors.New("pgpagent: malformed enc-val")
	}
	algo := string(algoNode.list[0].atom)
	switch algo {
	case "rsa":
		return rsaDecryptValue(gk, childByName(algoNode, "a"))
	case "ecc":
		return eccDecryptValue(gk, algoNode)
	default:
		return nil, errors.New("pgpagent: unsupported enc-val algorithm " + algo)
	}
}

func rsaDecryptValue(gk gripKey, mpiBytes []byte) ([]byte, error) {
	priv, ok := gk.priv.PrivateKey.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("pgpagent: selected key cannot RSA-decrypt")
	}
	c := new(big.Int).SetBytes(mpiBytes)
	if c.Cmp(priv.N) >= 0 {
		return nil, errors.New("pgpagent: RSA ciphertext out of range")
	}
	m := new(big.Int).Exp(c, priv.D, priv.N)
	return m.Bytes(), nil
}

func eccDecryptValue(gk gripKey, algoNode *sexpNode) ([]byte, error) {
	eph := childByName(algoNode, "e")
	encrypted := childByName(algoNode, "s")
	if len(eph) == 0 || len(encrypted) == 0 {
		return nil, errors.New("pgpagent: enc-val missing ephemeral or session key")
	}
	// GnuPG forwards the encrypted session key with its length byte
	// still attached (49 bytes: 0x30 || 48-byte wrapped key); the
	// unwrap needs the bare ciphertext.
	candidates := [][]byte{encrypted}
	if len(encrypted) > 1 && int(encrypted[0]) == len(encrypted)-1 {
		candidates = append(candidates, encrypted[1:])
	}
	var err error
	switch priv := gk.priv.PrivateKey.(type) {
	case *ecdh.PrivateKey:
		oid, err := pgp.OIDEncoded(gk.pub)
		if err != nil {
			return nil, err
		}
		fp := gk.pub.Fingerprint
		if gk.pub.Version == 5 && len(fp) > 20 {
			fp = fp[:20]
		}
		var block []byte
		for _, cand := range candidates {
			block, err = ecdh.Decrypt(priv, eph, cand, oid, fp)
			if err == nil {
				break
			}
		}
		if err != nil {
			return nil, err
		}
		return padSessionBlock(block), nil
	case *x25519.PrivateKey:
		var block []byte
		ephs := [][]byte{eph}
		if len(eph) > 1 && eph[0] == 0x40 {
			ephs = append(ephs, eph[1:])
		}
		for _, cand := range candidates {
			for _, e := range ephs {
				block, err = x25519.Decrypt(priv, e, cand)
				if err == nil {
					break
				}
			}
			if err == nil {
				break
			}
		}
		if err != nil {
			return nil, err
		}
		return padSessionBlock(block), nil
	}
	return nil, errors.New("pgpagent: selected key cannot ECC-decrypt")
}

// padSessionBlock re-applies the ECDH padding (to 40 bytes total) that
// gpg-agent returns ahead of the session key block.
func padSessionBlock(block []byte) []byte {
	if len(block) >= 40 {
		return block
	}
	padLen := 40 - len(block)
	out := make([]byte, 0, 40)
	out = append(out, block...)
	for range padLen {
		out = append(out, byte(padLen))
	}
	return out
}
