package pgpagent

import (
	"bytes"
	"errors"
	"strconv"
	"strings"
)

// Assuan wire helpers: command parameters are percent-escaped with '+'
// for spaces, data lines only escape %, CR and LF (as GnuPG does).

func unescapePlusArg(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '+':
			b.WriteByte(' ')
		case '%':
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil && i+2 < len(s) {
				b.WriteByte(byte(v))
				i += 2
			} else {
				b.WriteByte(s[i])
			}
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func unescapeData(s string) []byte {
	var out []byte
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				out = append(out, byte(v))
				i += 2
				continue
			}
		}
		out = append(out, s[i])
	}
	return out
}

func escapeData(data []byte) string {
	var b strings.Builder
	for _, c := range data {
		switch c {
		case '%':
			b.WriteString("%25")
		case '\r':
			b.WriteString("%0D")
		case '\n':
			b.WriteString("%0A")
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// --- S-expressions ---

type sexpNode struct {
	atom []byte
	list []*sexpNode
}

func (n *sexpNode) isList() bool { return n.list != nil }

func parseSexp(data []byte) (*sexpNode, error) {
	pos := 0
	node, err := parseSexpElem(data, &pos)
	if err != nil {
		return nil, err
	}
	return node, nil
}

func parseSexpElem(data []byte, pos *int) (*sexpNode, error) {
	if *pos >= len(data) {
		return nil, errors.New("pgpagent: truncated S-expression")
	}
	if data[*pos] == '(' {
		*pos++
		node := &sexpNode{list: []*sexpNode{}}
		for {
			if *pos >= len(data) {
				return nil, errors.New("pgpagent: unterminated S-expression list")
			}
			if data[*pos] == ')' {
				*pos++
				return node, nil
			}
			if data[*pos] == ' ' {
				*pos++
				continue
			}
			elem, err := parseSexpElem(data, pos)
			if err != nil {
				return nil, err
			}
			node.list = append(node.list, elem)
		}
	}
	// Atom: <len>:<bytes>
	start := *pos
	for *pos < len(data) && data[*pos] >= '0' && data[*pos] <= '9' {
		*pos++
	}
	if *pos == start || *pos >= len(data) || data[*pos] != ':' {
		return nil, errors.New("pgpagent: invalid S-expression atom")
	}
	length, err := strconv.Atoi(string(data[start:*pos]))
	if err != nil {
		return nil, err
	}
	*pos++ // ':'
	if *pos+length > len(data) {
		return nil, errors.New("pgpagent: truncated S-expression atom")
	}
	atom := data[*pos : *pos+length]
	*pos += length
	return &sexpNode{atom: atom}, nil
}

func sexpToken(b []byte) []byte {
	return []byte(strconv.Itoa(len(b)) + ":" + string(b))
}

func sexpElement(name string, value []byte) []byte {
	var buf bytes.Buffer
	buf.WriteByte('(')
	buf.Write(sexpToken([]byte(name)))
	buf.Write(sexpToken(value))
	buf.WriteByte(')')
	return buf.Bytes()
}

func sexpList(elems ...[]byte) []byte {
	var buf bytes.Buffer
	buf.WriteByte('(')
	for _, e := range elems {
		buf.Write(e)
	}
	buf.WriteByte(')')
	return buf.Bytes()
}

// childByName returns the value of the (name value) element in a list.
func childByName(list *sexpNode, name string) []byte {
	if list == nil || !list.isList() {
		return nil
	}
	for _, child := range list.list {
		if child.isList() && len(child.list) == 2 && string(child.list[0].atom) == name {
			return child.list[1].atom
		}
	}
	return nil
}

func buildSigSexp(algorithm string, r, s, signature []byte) []byte {
	var inner []byte
	switch algorithm {
	case "rsa":
		inner = sexpList(sexpToken([]byte("rsa")), sexpElement("s", signature))
	default:
		inner = sexpList(sexpToken([]byte(algorithm)), sexpElement("r", r), sexpElement("s", s))
	}
	return sexpList(sexpToken([]byte("sig-val")), inner)
}
