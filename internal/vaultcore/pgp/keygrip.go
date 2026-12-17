package pgp

import (
	"bytes"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"strings"

	ped25519 "github.com/ProtonMail/go-crypto/openpgp/ed25519"
	"github.com/ProtonMail/go-crypto/openpgp/elgamal"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	px25519 "github.com/ProtonMail/go-crypto/openpgp/x25519"
)

// Keygrip returns the GnuPG keygrip of a public key: the SHA-1 hash of
// its public parameters in canonical S-expression form, as libgcrypt
// computes it (the definition Sequoia documents from libgcrypt's
// per-algorithm comp_keygrip functions). GnuPG clients identify secret
// keys by grip, so the GPG agent must compute the same values.
func Keygrip(pub *packet.PublicKey) (string, error) {
	if pub == nil {
		return "", errors.New("pgp: no public key")
	}
	h := sha1.New()
	switch pub.PubKeyAlgo {
	case packet.PubKeyAlgoRSA, packet.PubKeyAlgoRSAEncryptOnly, packet.PubKeyAlgoRSASignOnly:
		rsaPub, ok := pub.PublicKey.(*rsa.PublicKey)
		if !ok {
			return "", errors.New("pgp: RSA key with unexpected public key type")
		}
		// libgcrypt hashes a zero byte followed by the modulus.
		h.Write([]byte{0})
		h.Write(rsaPub.N.Bytes())
	case packet.PubKeyAlgoDSA:
		dsaPub, ok := pub.PublicKey.(*dsa.PublicKey)
		if !ok {
			return "", errors.New("pgp: DSA key with unexpected public key type")
		}
		for _, kv := range []struct {
			kind string
			v    *big.Int
		}{{"p", dsaPub.P}, {"q", dsaPub.Q}, {"g", dsaPub.G}, {"y", dsaPub.Y}} {
			writeSexpMPI(h, kv.kind, kv.v.Bytes())
		}
	case packet.PubKeyAlgoElGamal:
		elgPub, ok := pub.PublicKey.(*elgamal.PublicKey)
		if !ok {
			return "", errors.New("pgp: ElGamal key with unexpected public key type")
		}
		for _, kv := range []struct {
			kind string
			v    *big.Int
		}{{"p", elgPub.P}, {"g", elgPub.G}, {"y", elgPub.Y}} {
			writeSexpMPI(h, kv.kind, kv.v.Bytes())
		}
	case packet.PubKeyAlgoECDSA, packet.PubKeyAlgoECDH, packet.PubKeyAlgoEdDSA,
		packet.PubKeyAlgoEd25519, packet.PubKeyAlgoX25519:
		if err := writeECCKeygrip(h, pub); err != nil {
			return "", err
		}
	default:
		return "", fmt.Errorf("pgp: keygrip not defined for algorithm %d", pub.PubKeyAlgo)
	}
	return strings.ToUpper(hex.EncodeToString(h.Sum(nil))), nil
}

// writeSexpMPI hashes one MPI parameter in libgcrypt's keygrip form:
// "(1:<kind><len>:<value>)" with a zero byte prepended when the value's
// top bit is set (so it is not read as a negative signed MPI).
func writeSexpMPI(h interface{ Write([]byte) (int, error) }, kind string, value []byte) {
	prefix := []byte(nil)
	if len(value) > 0 && value[0]&0x80 != 0 {
		prefix = []byte{0}
	}
	writeSexpValue(h, kind, prefix, value)
}

func writeSexpValue(h interface{ Write([]byte) (int, error) }, kind string, prefix, value []byte) {
	_, _ = fmt.Fprintf(h, "(1:%s%d:", kind, len(value)+len(prefix))
	_, _ = h.Write(prefix)
	_, _ = h.Write(value)
	_, _ = h.Write([]byte(")"))
}

func writeECCKeygrip(h interface{ Write([]byte) (int, error) }, pub *packet.PublicKey) error {
	params, err := eccCurveParams(pub)
	if err != nil {
		return err
	}
	point, err := eccPointBytes(pub)
	if err != nil {
		return err
	}
	if len(point) > 0 && point[0] == 0x40 {
		point = point[1:]
	}
	for _, kv := range []struct {
		kind string
		v    []byte
	}{{"p", params.p}, {"a", params.a}, {"b", params.b}, {"g", params.g}, {"n", params.n}, {"q", point}} {
		writeSexpValue(h, kv.kind, nil, kv.v)
	}
	return nil
}

type eccParams struct{ p, a, b, g, n []byte }

// eccCurveParams returns the curve parameters libgcrypt hashes for a
// keygrip: p, a, b, generator and order. Generic curves (NIST,
// Brainpool) expose them through their elliptic.Curve; Ed25519 and
// Curve25519 use the fixed tables libgcrypt defines.
func eccCurveParams(pub *packet.PublicKey) (eccParams, error) {
	if curve, ok := genericCurveOf(pub.PublicKey); ok {
		prm := curve.Params()
		// All generic curves here are short Weierstrass with a = -3.
		a := new(big.Int).Sub(prm.P, big.NewInt(3))
		return eccParams{
			p: prm.P.Bytes(),
			a: a.Bytes(),
			b: prm.B.Bytes(),
			g: elliptic.Marshal(curve, prm.Gx, prm.Gy),
			n: prm.N.Bytes(),
		}, nil
	}
	name := curveNameOf(pub.PublicKey)
	switch pub.PubKeyAlgo {
	case packet.PubKeyAlgoEd25519:
		if name == "" || name == "ed25519" {
			return ed25519Params(), nil
		}
	case packet.PubKeyAlgoEdDSA:
		if name == "ed25519" {
			return ed25519Params(), nil
		}
	case packet.PubKeyAlgoECDH, packet.PubKeyAlgoX25519:
		if name == "curve25519" || pub.PubKeyAlgo == packet.PubKeyAlgoX25519 {
			return cv25519Params(), nil
		}
	}
	return eccParams{}, fmt.Errorf("pgp: unsupported curve %q for keygrip", name)
}

func ed25519Params() eccParams {
	p, _ := hex.DecodeString("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed")
	b, _ := hex.DecodeString("2dfc9311d490018c7338bf8688861767ff8ff5b2bebe27548a14b235eca6874a")
	n, _ := hex.DecodeString("1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed")
	g := []byte{0x04}
	seg, _ := hex.DecodeString("216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a")
	g = append(g, seg...)
	g = append(g, bytes.Repeat([]byte{0x66}, 31)...)
	g = append(g, 0x58)
	return eccParams{p: p, a: []byte{0x01}, b: b, g: g, n: n}
}

func cv25519Params() eccParams {
	ed := ed25519Params()
	g := []byte{0x04}
	g = append(g, make([]byte, 31)...)
	g = append(g, 0x09)
	suffix, _ := hex.DecodeString("20ae19a1b8a086b4e01edd2c7748d14c923d4d7e6d7c61b229e9c5a27eced3d9")
	g = append(g, suffix...)
	return eccParams{p: ed.p, a: []byte{0x01, 0xdb, 0x41}, b: []byte{0x01}, g: g, n: ed.n}
}

// genericCurveOf returns the stdlib elliptic.Curve behind ProtonMail's
// generic ECC public keys, when the key wraps one.
func genericCurveOf(pub any) (elliptic.Curve, bool) {
	v := reflect.ValueOf(pub)
	m := v.MethodByName("GetCurve")
	if !m.IsValid() {
		return nil, false
	}
	results := m.Call(nil)
	if len(results) != 1 {
		return nil, false
	}
	v = results[0]
	for v.Kind() == reflect.Interface || v.Kind() == reflect.Ptr {
		if v.IsNil() {
			return nil, false
		}
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return nil, false
	}
	field := v.FieldByName("Curve")
	if !field.IsValid() || !field.CanInterface() {
		return nil, false
	}
	curve, ok := field.Interface().(elliptic.Curve)
	return curve, ok
}

// curveNameOf returns the curve name of an ECC public key ("ed25519",
// "curve25519", "P-256", …), or "" for stdlib key types.
func curveNameOf(pub any) string {
	v := reflect.ValueOf(pub)
	m := v.MethodByName("GetCurve")
	if !m.IsValid() {
		return ""
	}
	results := m.Call(nil)
	if len(results) != 1 {
		return ""
	}
	if nm := results[0].MethodByName("GetCurveName"); nm.IsValid() {
		nameResults := nm.Call(nil)
		if len(nameResults) == 1 {
			return strings.ToLower(nameResults[0].String())
		}
	}
	return ""
}

// eccPointBytes returns the public point in packet MPI form (with the
// 0x40 prefix libgcrypt uses for native points, when present).
func eccPointBytes(pub *packet.PublicKey) ([]byte, error) {
	switch k := pub.PublicKey.(type) {
	case ed25519.PublicKey:
		return []byte(k), nil
	case *ecdsa.PublicKey:
		return elliptic.Marshal(k.Curve, k.X, k.Y), nil
	case *ecdh.PublicKey:
		return k.Bytes(), nil
	case *ped25519.PublicKey:
		return k.Point, nil
	case *px25519.PublicKey:
		return k.Point, nil
	}
	if m, ok := pub.PublicKey.(interface{ MarshalPoint() []byte }); ok {
		return m.MarshalPoint(), nil
	}
	return nil, fmt.Errorf("pgp: unsupported public key type %T for keygrip", pub.PublicKey)
}

// OIDEncoded returns the curve OID field of an ECC public key packet
// exactly as stored (length byte plus content), as the ECDH KDF
// parameters require.
func OIDEncoded(pub *packet.PublicKey) ([]byte, error) {
	var buf bytes.Buffer
	if err := pub.Serialize(&buf); err != nil {
		return nil, err
	}
	raw := buf.Bytes()
	// Skip the packet header (one or two length octets for key packets).
	if len(raw) < 2 {
		return nil, errors.New("pgp: truncated public key packet")
	}
	var body []byte
	if raw[0]&0x40 != 0 {
		l := int(raw[1])
		switch {
		case l < 192:
			body = raw[2:]
		case l < 224:
			if len(raw) < 3 {
				return nil, errors.New("pgp: truncated public key packet")
			}
			body = raw[3:]
		default:
			if len(raw) < 6 {
				return nil, errors.New("pgp: truncated public key packet")
			}
			body = raw[6:]
		}
	} else {
		switch raw[0] & 0x03 {
		case 0:
			body = raw[2:]
		case 1:
			body = raw[3:]
		case 2:
			body = raw[5:]
		default:
			body = raw[1:]
		}
	}
	// version(1) || time(4) || algo(1) || OID length(1) || OID
	if len(body) < 7 {
		return nil, errors.New("pgp: public key packet has no curve OID")
	}
	oidLen := int(body[6])
	if len(body) < 7+oidLen {
		return nil, errors.New("pgp: truncated curve OID")
	}
	return body[6 : 7+oidLen], nil
}
