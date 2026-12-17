package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/txchen/govault/internal/vaultcore/export"
	"github.com/txchen/govault/internal/vaultcore/pgp"
	"github.com/txchen/govault/internal/vaultcore/profile"
	"github.com/txchen/govault/internal/vaultcore/state"
)

// gpgCmd runs OpenPGP operations with a GPG key item in the vault:
// sign, verify, encrypt and decrypt. Input comes from --file or
// stdin; output goes to stdout or --output.
func (a *app) gpgCmd(p *parsed) response {
	op := p.arg(0)
	switch op {
	case "sign", "verify", "encrypt", "decrypt":
	default:
		return failure(fmt.Sprintf("`gpg` subcommand not found: %s.", op))
	}
	id := p.arg(1)
	if id == "" {
		return failure("`id` was not provided.")
	}
	return a.unlocked(func(v *profile.Vault) response {
		c, fail := findItem(v, strings.ToLower(id), func(c *state.Cipher) bool {
			return state.IsGPGItem(c)
		})
		if fail != nil {
			return *fail
		}
		return a.runGPGOp(v, c, op, p)
	})
}

func (a *app) runGPGOp(v *profile.Vault, c *state.Cipher, op string, p *parsed) response {
	pub, privArmor, _ := state.StoredGPGKeys(c)
	privateOp := op == "sign" || op == "decrypt"
	if privateOp && c.Reprompt == 1 {
		return failure("This item is protected by master password reprompt; gv will not use its private key.")
	}
	if !privateOp && pub == "" && op != "decrypt" {
		return failure("This item has no public key.")
	}

	input, err := a.gpgInput(p)
	if err != nil {
		return failure(err.Error())
	}
	passphrase, fail := a.sendPassword(p)
	if fail != nil {
		return *fail
	}

	var out []byte
	switch op {
	case "sign":
		resolved, ok := a.resolveGPGPrivate(v, c, privArmor, passphrase)
		if !ok {
			return failure("The private key could not be unlocked: no stored passphrase or linked login matches.")
		}
		sig, err := pgp.SignMessage(resolved, "", input, p.has("text"))
		if err != nil {
			return failure(userMessage(err))
		}
		out = []byte(sig)
	case "verify":
		sigFile := optValue(p, "signature")
		if sigFile == "" {
			return failure("Give --signature <file> with the detached signature to verify.")
		}
		signature, err := readLimited(sigFile, export.MaxFileSize)
		if err != nil {
			return failure(err.Error())
		}
		fpr, err := pgp.VerifySignature(pub, input, signature, p.has("text"))
		if err != nil {
			return failure(userMessage(err))
		}
		return success(message{title: "Signature valid.", text: ptr(fpr)})
	case "encrypt":
		ct, err := pgp.EncryptMessage(pub, nil, input, "", "")
		if err != nil {
			return failure(userMessage(err))
		}
		out = []byte(ct)
	case "decrypt":
		resolved, ok := a.resolveGPGPrivate(v, c, privArmor, passphrase)
		if !ok {
			return failure("The private key could not be unlocked: no stored passphrase or linked login matches.")
		}
		plain, _, err := pgp.DecryptMessage(resolved, "", input)
		if err != nil {
			return failure(userMessage(err))
		}
		out = plain
	}
	if output := optValue(p, "output"); output != "" {
		if err := writePrivateFile(output, out); err != nil {
			return failure(err.Error())
		}
		return msg("Saved to " + output)
	}
	return str(string(out))
}

func (a *app) gpgInput(p *parsed) ([]byte, error) {
	if file := optValue(p, "file"); file != "" {
		return readLimited(file, export.MaxFileSize)
	}
	if a.env.Stdin == nil {
		return nil, nil
	}
	data, err := io.ReadAll(io.LimitReader(a.env.Stdin, export.MaxFileSize+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > export.MaxFileSize {
		return nil, errTooLarge
	}
	return data, nil
}

// resolveGPGPrivate unlocks the item's private key with, in order, an
// explicit passphrase (env/file), the passphrase stored on the item,
// and linked logins' passwords.
func (a *app) resolveGPGPrivate(v *profile.Vault, c *state.Cipher, privArmor, explicit string) (string, bool) {
	if privArmor == "" {
		return "", false
	}
	var candidates []string
	if explicit != "" {
		candidates = append(candidates, explicit)
	}
	if pass := state.StoredGPGPassphrase(c); pass != "" {
		candidates = append(candidates, pass)
	}
	byID := map[string]*state.Cipher{}
	for _, other := range v.Ciphers {
		byID[other.ID] = other
	}
	for _, linkedID := range state.LinkedIDs(c) {
		linked := byID[linkedID]
		if linked == nil || linked.Login == nil || linked.HidePassword || linked.Login.Password == "" {
			continue
		}
		candidates = append(candidates, linked.Login.Password)
	}
	unlocked, err := pgp.UnlockArmor(privArmor, candidates)
	if err != nil {
		return "", false
	}
	return unlocked, true
}
