package gen

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"

	"golang.org/x/crypto/ssh"
)

// Post-quantum hybrid SSH signature keys, per draft-ietf-sshm-composite-sigs:
// an ML-DSA key and a classical key sign together, and both signatures must
// verify. Only the hybrid forms OpenSSH speaks are supported; pure ML-DSA
// (ssh-mldsa-44) is not understood by OpenSSH clients.
const (
	AlgoMLDSA44Ed25519 = "ssh-mldsa44-ed25519"
	AlgoMLDSA87P384    = "ssh-mldsa87-p384"
)

const compositePrefix = "CompositeAlgorithmSignatures2025"

func compositeLabel(algo string) string {
	if algo == AlgoMLDSA87P384 {
		return "COMPSIG-MLDSA87-ECDSA-P384-SHA512"
	}
	return "COMPSIG-MLDSA44-Ed25519-SHA512"
}

func mldsaParams(algo string) mldsa.Parameters {
	if algo == AlgoMLDSA87P384 {
		return mldsa.MLDSA87()
	}
	return mldsa.MLDSA44()
}

func mldsaPubLen(algo string) int {
	if algo == AlgoMLDSA87P384 {
		return 2592
	}
	return 1312
}

func mldsaSigLen(algo string) int {
	return mldsaParams(algo).SignatureSize()
}

// CompositeKey is a hybrid ML-DSA + classical SSH key. It keeps only the
// seeds (as OpenSSH stores them) and derives signing material on demand.
// It implements ssh.Signer and ssh.PublicKey.
type CompositeKey struct {
	algo      string
	mldsaSeed []byte
	edSeed    []byte // ssh-mldsa44-ed25519 only
	ecdsaD    *big.Int

	mldsaPriv *mldsa.PrivateKey
	mldsaPub  []byte
	ecPub     []byte // Ed25519 public key, or uncompressed P-384 point
	ecdsaPriv *ecdsa.PrivateKey
}

// Type returns the SSH algorithm name.
func (k *CompositeKey) Type() string { return k.algo }

// derive builds the ML-DSA key and the classical public key from the seeds.
func (k *CompositeKey) derive() error {
	priv, err := mldsa.NewPrivateKey(mldsaParams(k.algo), k.mldsaSeed)
	if err != nil {
		return err
	}
	k.mldsaPriv = priv
	k.mldsaPub = priv.PublicKey().Bytes()
	if len(k.mldsaPub) != mldsaPubLen(k.algo) {
		return fmt.Errorf("gen: unexpected ML-DSA public key length %d", len(k.mldsaPub))
	}
	if k.algo == AlgoMLDSA87P384 {
		x, y := elliptic.P384().ScalarBaseMult(k.ecdsaD.Bytes())
		if x == nil {
			return errors.New("gen: invalid ECDSA private key")
		}
		k.ecPub = elliptic.Marshal(elliptic.P384(), x, y)
		k.ecdsaPriv = &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: elliptic.P384(), X: x, Y: y}, D: k.ecdsaD}
	} else {
		pub := ed25519.NewKeyFromSeed(k.edSeed).Public().(ed25519.PublicKey)
		k.ecPub = []byte(pub)
	}
	return nil
}

// Marshal returns the SSH wire public key blob.
func (k *CompositeKey) Marshal() []byte {
	var buf bytes.Buffer
	writeSSHString(&buf, []byte(k.algo))
	writeSSHString(&buf, k.compositePublic())
	return buf.Bytes()
}

func (k *CompositeKey) compositePublic() []byte {
	var buf bytes.Buffer
	buf.Write(k.mldsaPub)
	if k.algo == AlgoMLDSA87P384 {
		writeSSHString(&buf, k.ecPub)
	} else {
		buf.Write(k.ecPub)
	}
	return buf.Bytes()
}

// MarshalAuthorizedKey renders the authorized_keys line.
func (k *CompositeKey) MarshalAuthorizedKey() []byte {
	return ssh.MarshalAuthorizedKey(k)
}

// PublicKey returns the key as an ssh.PublicKey (itself).
func (k *CompositeKey) PublicKey() ssh.PublicKey { return k }

// Signer returns the key as an ssh.Signer (itself).
func (k *CompositeKey) Signer() ssh.Signer { return k }

// Public returns the key as an ssh.PublicKey.
func (k *CompositeKey) Public() ssh.PublicKey { return k }

// Wipe clears the held seeds.
func (k *CompositeKey) Wipe() {
	clear(k.mldsaSeed)
	clear(k.edSeed)
	if k.ecdsaD != nil {
		buf := make([]byte, 48)
		k.ecdsaD.FillBytes(buf)
		clear(buf)
		k.ecdsaD.SetUint64(0)
	}
}

func compositeMessage(data []byte, algo string) []byte {
	label := compositeLabel(algo)
	h := sha512.Sum512(data)
	msg := make([]byte, 0, len(compositePrefix)+len(label)+1+len(h))
	msg = append(msg, compositePrefix...)
	msg = append(msg, label...)
	msg = append(msg, 0) // len(ctx), ctx is empty in SSH
	msg = append(msg, h[:]...)
	return msg
}

// Sign implements ssh.Signer.
func (k *CompositeKey) Sign(randReader io.Reader, data []byte) (*ssh.Signature, error) {
	if k.mldsaPriv == nil {
		return nil, errors.New("gen: composite key not derived")
	}
	msg := compositeMessage(data, k.algo)
	mldsaSig, err := k.mldsaPriv.Sign(randReader, msg, &mldsa.Options{Context: compositeLabel(k.algo)})
	if err != nil {
		return nil, err
	}
	var blob bytes.Buffer
	blob.Write(mldsaSig)
	switch k.algo {
	case AlgoMLDSA87P384:
		priv := k.ecdsaPriv
		digest := sha512.Sum512(msg)
		r, s, err := ecdsa.Sign(randReader, priv, digest[:])
		if err != nil {
			return nil, err
		}
		writeMPInt(&blob, r)
		writeMPInt(&blob, s)
	default:
		blob.Write(ed25519.Sign(ed25519.NewKeyFromSeed(k.edSeed), msg))
	}
	return &ssh.Signature{Format: k.algo, Blob: blob.Bytes()}, nil
}

// Verify implements ssh.PublicKey.
func (k *CompositeKey) Verify(data []byte, sig *ssh.Signature) error {
	if k.mldsaPriv == nil || len(k.mldsaPub) == 0 {
		if err := k.derive(); err != nil {
			return err
		}
	}
	if sig.Format != k.algo {
		return fmt.Errorf("gen: signature format %q, want %q", sig.Format, k.algo)
	}
	msg := compositeMessage(data, k.algo)
	sigLen := mldsaSigLen(k.algo)
	if len(sig.Blob) < sigLen {
		return errors.New("gen: composite signature too short")
	}
	mldsaSig, rest := sig.Blob[:sigLen], sig.Blob[sigLen:]
	pub, err := mldsa.NewPublicKey(mldsaParams(k.algo), k.mldsaPub)
	if err != nil {
		return err
	}
	if err := mldsa.Verify(pub, msg, mldsaSig, &mldsa.Options{Context: compositeLabel(k.algo)}); err != nil {
		return err
	}
	switch k.algo {
	case AlgoMLDSA87P384:
		r, rest, err := readMPInt(rest)
		if err != nil {
			return err
		}
		s, rest, err := readMPInt(rest)
		if err != nil {
			return err
		}
		if len(rest) != 0 {
			return errors.New("gen: trailing data in composite signature")
		}
		x, y := elliptic.Unmarshal(elliptic.P384(), k.ecPub)
		if x == nil {
			return errors.New("gen: invalid ECDSA public key")
		}
		digest := sha512.Sum512(msg)
		if !ecdsa.Verify(&ecdsa.PublicKey{Curve: elliptic.P384(), X: x, Y: y}, digest[:], r, s) {
			return errors.New("gen: ECDSA component did not verify")
		}
	default:
		if len(rest) != ed25519.SignatureSize {
			return errors.New("gen: composite signature has wrong length")
		}
		if !ed25519.Verify(ed25519.PublicKey(k.ecPub), msg, rest) {
			return errors.New("gen: Ed25519 component did not verify")
		}
	}
	return nil
}

var _ ssh.Signer = (*CompositeKey)(nil)
var _ ssh.PublicKey = (*CompositeKey)(nil)

// --- OpenSSH private key file format ---

const opensshMagic = "openssh-key-v1\x00"

func writeSSHString(buf *bytes.Buffer, b []byte) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(b)))
	buf.Write(lenBuf[:])
	buf.Write(b)
}

func readSSHString(data []byte) ([]byte, []byte, error) {
	if len(data) < 4 {
		return nil, nil, errors.New("gen: truncated SSH string")
	}
	n := binary.BigEndian.Uint32(data[:4])
	data = data[4:]
	if uint64(len(data)) < uint64(n) {
		return nil, nil, errors.New("gen: truncated SSH string")
	}
	return data[:n], data[n:], nil
}

func writeMPInt(buf *bytes.Buffer, n *big.Int) {
	b := n.Bytes()
	if len(b) > 0 && b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	writeSSHString(buf, b)
}

func readMPInt(data []byte) (*big.Int, []byte, error) {
	b, rest, err := readSSHString(data)
	if err != nil {
		return nil, nil, err
	}
	return new(big.Int).SetBytes(b), rest, nil
}

// ParseOpenSSHPrivateKey parses an unencrypted OpenSSH composite key
// (ssh-mldsa44-ed25519 or ssh-mldsa87-p384). Passphrase-protected keys
// and other key types are errors.
func ParseOpenSSHPrivateKey(pemText string) (*CompositeKey, error) {
	block, _ := pem.Decode([]byte(pemText))
	if block == nil || block.Type != "OPENSSH PRIVATE KEY" {
		return nil, errors.New("gen: not an OpenSSH private key")
	}
	data := block.Bytes
	if !bytes.HasPrefix(data, []byte(opensshMagic)) {
		return nil, errors.New("gen: not an OpenSSH private key")
	}
	data = data[len(opensshMagic):]
	var cipherName, kdfName, kdfOpts []byte
	var err error
	if cipherName, data, err = readSSHString(data); err != nil {
		return nil, err
	}
	if kdfName, data, err = readSSHString(data); err != nil {
		return nil, err
	}
	if kdfOpts, data, err = readSSHString(data); err != nil {
		return nil, err
	}
	if string(cipherName) != "none" || string(kdfName) != "none" || len(kdfOpts) != 0 {
		return nil, errors.New("gen: passphrase-protected keys are not supported")
	}
	if len(data) < 4 {
		return nil, errors.New("gen: truncated OpenSSH private key")
	}
	nkeys := binary.BigEndian.Uint32(data[:4])
	data = data[4:]
	if nkeys != 1 {
		return nil, fmt.Errorf("gen: OpenSSH private key holds %d keys, want 1", nkeys)
	}
	if _, data, err = readSSHString(data); err != nil {
		return nil, err
	}
	// The private section is one length-prefixed string.
	var section []byte
	if section, _, err = readSSHString(data); err != nil {
		return nil, err
	}
	data = section
	if len(data) < 8 {
		return nil, errors.New("gen: truncated OpenSSH private key")
	}
	check1 := binary.BigEndian.Uint32(data[:4])
	check2 := binary.BigEndian.Uint32(data[4:8])
	if check1 != check2 {
		return nil, errors.New("gen: OpenSSH private key checkints differ")
	}
	data = data[8:]
	var keyType, pubBlob, privBlob, comment []byte
	if keyType, data, err = readSSHString(data); err != nil {
		return nil, err
	}
	if pubBlob, data, err = readSSHString(data); err != nil {
		return nil, err
	}
	if privBlob, data, err = readSSHString(data); err != nil {
		return nil, err
	}
	if comment, data, err = readSSHString(data); err != nil {
		return nil, err
	}
	_ = comment
	for i, b := range data {
		if b != byte(i+1) {
			return nil, errors.New("gen: OpenSSH private key padding is wrong")
		}
	}
	k := &CompositeKey{algo: string(keyType)}
	switch k.algo {
	case AlgoMLDSA44Ed25519:
		if len(privBlob) != 64 {
			return nil, fmt.Errorf("gen: composite private key has %d bytes, want 64", len(privBlob))
		}
		k.mldsaSeed = append([]byte(nil), privBlob[:32]...)
		k.edSeed = append([]byte(nil), privBlob[32:]...)
	case AlgoMLDSA87P384:
		if len(privBlob) < 33 {
			return nil, errors.New("gen: truncated composite private key")
		}
		k.mldsaSeed = append([]byte(nil), privBlob[:32]...)
		d, rest, err := readMPInt(privBlob[32:])
		if err != nil {
			return nil, err
		}
		if len(rest) != 0 {
			return nil, errors.New("gen: trailing data in composite private key")
		}
		k.ecdsaD = d
	default:
		return nil, fmt.Errorf("gen: unsupported composite key type %q", k.algo)
	}
	if err := k.derive(); err != nil {
		k.Wipe()
		return nil, err
	}
	// The private section stores the raw composite public key.
	if !bytes.Equal(pubBlob, k.compositePublic()) {
		k.Wipe()
		return nil, errors.New("gen: stored public key does not match the private key")
	}
	return k, nil
}

// MarshalOpenSSHPrivateKey renders the key in OpenSSH's private key
// format, unencrypted, with the given comment.
func (k *CompositeKey) MarshalOpenSSHPrivateKey(comment string) (string, error) {
	if k.mldsaPriv == nil {
		if err := k.derive(); err != nil {
			return "", err
		}
	}
	var privSeed bytes.Buffer
	privSeed.Write(k.mldsaSeed)
	if k.algo == AlgoMLDSA87P384 {
		writeMPInt(&privSeed, k.ecdsaD)
	} else {
		privSeed.Write(k.edSeed)
	}
	var check [4]byte
	if _, err := rand.Read(check[:]); err != nil {
		return "", err
	}
	var section bytes.Buffer
	section.Write(check[:])
	section.Write(check[:])
	writeSSHString(&section, []byte(k.algo))
	writeSSHString(&section, k.compositePublic())
	writeSSHString(&section, privSeed.Bytes())
	writeSSHString(&section, []byte(comment))
	for pad := byte(1); section.Len()%8 != 0; pad++ {
		section.WriteByte(pad)
	}
	// The private section travels as one length-prefixed string after
	// the public section header.
	var out bytes.Buffer
	out.WriteString(opensshMagic)
	writeSSHString(&out, []byte("none"))
	writeSSHString(&out, []byte("none"))
	writeSSHString(&out, nil)
	var nkeys [4]byte
	binary.BigEndian.PutUint32(nkeys[:], 1)
	out.Write(nkeys[:])
	writeSSHString(&out, k.Marshal())
	writeSSHString(&out, section.Bytes())
	block := &pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: out.Bytes()}
	return string(pem.EncodeToMemory(block)), nil
}

// GenerateCompositeSSHKey creates a fresh hybrid key of the given type.
func GenerateCompositeSSHKey(algo, comment string) (SSHKey, error) {
	k := &CompositeKey{algo: algo}
	switch algo {
	case AlgoMLDSA44Ed25519:
		k.mldsaSeed = make([]byte, 32)
		if _, err := rand.Read(k.mldsaSeed); err != nil {
			return SSHKey{}, err
		}
		_, edPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return SSHKey{}, err
		}
		k.edSeed = append([]byte(nil), edPriv.Seed()...)
		clear(edPriv)
	case AlgoMLDSA87P384:
		k.mldsaSeed = make([]byte, 32)
		if _, err := rand.Read(k.mldsaSeed); err != nil {
			return SSHKey{}, err
		}
		priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return SSHKey{}, err
		}
		k.ecdsaD = priv.D
	default:
		return SSHKey{}, fmt.Errorf("gen: unsupported composite key type %q", algo)
	}
	if err := k.derive(); err != nil {
		k.Wipe()
		return SSHKey{}, err
	}
	defer k.Wipe()
	privPEM, err := k.MarshalOpenSSHPrivateKey(comment)
	if err != nil {
		return SSHKey{}, err
	}
	return SSHKey{
		PrivateKey:     privPEM,
		PublicKey:      authorizedKey(k, comment),
		KeyFingerprint: ssh.FingerprintSHA256(k),
	}, nil
}
