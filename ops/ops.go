// Package ops implements the chainable byte transformations used by lekha.
package ops

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// Func transforms input bytes. arg is the text after "name:" in the op spec.
type Func func(in []byte, arg string) ([]byte, error)

// Op describes one registered operation.
type Op struct {
	Name    string
	Aliases []string
	Help    string
	Arg     string // description of the argument, empty if none
	NeedArg bool
	Fn      Func
}

var registry = map[string]*Op{}
var ordered []*Op

func register(op *Op) {
	ordered = append(ordered, op)
	registry[op.Name] = op
	for _, a := range op.Aliases {
		registry[a] = op
	}
}

// List returns all operations in registration order.
func List() []*Op { return ordered }

// Lookup finds an op by name or alias.
func Lookup(name string) (*Op, bool) {
	op, ok := registry[strings.ToLower(name)]
	return op, ok
}

// Step is one parsed element of an op chain.
type Step struct {
	Op  *Op
	Arg string
	Raw string
}

// ParseChain parses "b64d,hexe,xor:key,rot:5".
func ParseChain(spec string) ([]Step, error) {
	var steps []Step
	for _, raw := range splitChain(spec) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		name, arg, hasArg := strings.Cut(raw, ":")
		if !hasArg {
			name, arg, hasArg = strings.Cut(raw, "=")
		}
		op, ok := Lookup(strings.TrimSpace(name))
		if !ok {
			return nil, fmt.Errorf("unknown operation %q (see --list)", name)
		}
		if op.NeedArg && (!hasArg || arg == "") {
			return nil, fmt.Errorf("operation %q needs an argument: %s:%s", op.Name, op.Name, op.Arg)
		}
		steps = append(steps, Step{Op: op, Arg: arg, Raw: raw})
	}
	if len(steps) == 0 {
		return nil, errors.New("no operations given")
	}
	return steps, nil
}

// splitChain splits on commas, honouring a backslash escape so xor keys may contain commas.
func splitChain(spec string) []string {
	var parts []string
	var cur strings.Builder
	for i := 0; i < len(spec); i++ {
		c := spec[i]
		if c == '\\' && i+1 < len(spec) {
			cur.WriteByte(spec[i+1])
			i++
			continue
		}
		if c == ',' {
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	return append(parts, cur.String())
}

// Run applies each step in order.
func Run(steps []Step, in []byte) ([]byte, error) {
	data := in
	for i, s := range steps {
		out, err := s.Op.Fn(data, s.Arg)
		if err != nil {
			return nil, fmt.Errorf("step %d (%s): %w", i+1, s.Raw, err)
		}
		data = out
	}
	return data, nil
}

// ---------------------------------------------------------------- helpers

func stripSpace(in []byte) string {
	return strings.Map(func(r rune) rune {
		if r == ' ' || r == '\n' || r == '\r' || r == '\t' {
			return -1
		}
		return r
	}, string(in))
}

func b64decode(in []byte, enc *base64.Encoding) ([]byte, error) {
	s := stripSpace(in)
	s = strings.TrimRight(s, "=")
	return enc.WithPadding(base64.NoPadding).DecodeString(s)
}

func rotN(in []byte, n int) []byte {
	n = ((n % 26) + 26) % 26
	out := make([]byte, len(in))
	for i, c := range in {
		switch {
		case c >= 'a' && c <= 'z':
			out[i] = 'a' + (c-'a'+byte(n))%26
		case c >= 'A' && c <= 'Z':
			out[i] = 'A' + (c-'A'+byte(n))%26
		default:
			out[i] = c
		}
	}
	return out
}

// ParseKey reads an xor key: "0x" prefix means hex bytes, otherwise literal text.
func ParseKey(arg string) ([]byte, error) {
	if strings.HasPrefix(strings.ToLower(arg), "0x") {
		k, err := hex.DecodeString(arg[2:])
		if err != nil {
			return nil, fmt.Errorf("bad hex key: %w", err)
		}
		if len(k) == 0 {
			return nil, errors.New("empty key")
		}
		return k, nil
	}
	if arg == "" {
		return nil, errors.New("empty key")
	}
	return []byte(arg), nil
}

func hexDigest(sum []byte) []byte { return []byte(hex.EncodeToString(sum)) }

// ---------------------------------------------------------------- registry

func init() {
	register(&Op{Name: "b64e", Aliases: []string{"base64", "tobase64"}, Help: "base64 encode",
		Fn: func(in []byte, _ string) ([]byte, error) {
			return []byte(base64.StdEncoding.EncodeToString(in)), nil
		}})
	register(&Op{Name: "b64d", Aliases: []string{"frombase64"}, Help: "base64 decode (padding optional, URL-safe accepted)",
		Fn: func(in []byte, _ string) ([]byte, error) {
			s := stripSpace(in)
			if strings.ContainsAny(s, "-_") {
				return b64decode([]byte(s), base64.URLEncoding)
			}
			return b64decode([]byte(s), base64.StdEncoding)
		}})
	register(&Op{Name: "b64ue", Help: "base64url encode (no padding)",
		Fn: func(in []byte, _ string) ([]byte, error) {
			return []byte(base64.RawURLEncoding.EncodeToString(in)), nil
		}})
	register(&Op{Name: "b32e", Aliases: []string{"base32"}, Help: "base32 encode",
		Fn: func(in []byte, _ string) ([]byte, error) {
			return []byte(base32.StdEncoding.EncodeToString(in)), nil
		}})
	register(&Op{Name: "b32d", Help: "base32 decode (padding optional)",
		Fn: func(in []byte, _ string) ([]byte, error) {
			s := strings.ToUpper(strings.TrimRight(stripSpace(in), "="))
			return base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
		}})
	register(&Op{Name: "hexe", Aliases: []string{"tohex"}, Help: "hex encode (lowercase)",
		Fn: func(in []byte, _ string) ([]byte, error) {
			return []byte(hex.EncodeToString(in)), nil
		}})
	register(&Op{Name: "hexd", Aliases: []string{"fromhex"}, Help: "hex decode (ignores spaces, colons, 0x and \\x)",
		Fn: func(in []byte, _ string) ([]byte, error) {
			s := stripSpace(in)
			s = strings.NewReplacer("0x", "", "0X", "", "\\x", "", ":", "", "-", "").Replace(s)
			return hex.DecodeString(s)
		}})
	register(&Op{Name: "urle", Help: "URL (percent) encode, query style",
		Fn: func(in []byte, _ string) ([]byte, error) {
			return []byte(url.QueryEscape(string(in))), nil
		}})
	register(&Op{Name: "urld", Help: "URL (percent) decode, '+' becomes space",
		Fn: func(in []byte, _ string) ([]byte, error) {
			s, err := url.QueryUnescape(string(in))
			return []byte(s), err
		}})
	register(&Op{Name: "htmle", Help: "HTML entity encode (<>&'\")",
		Fn: func(in []byte, _ string) ([]byte, error) {
			return []byte(html.EscapeString(string(in))), nil
		}})
	register(&Op{Name: "htmld", Help: "HTML entity decode (named and numeric)",
		Fn: func(in []byte, _ string) ([]byte, error) {
			return []byte(html.UnescapeString(string(in))), nil
		}})
	register(&Op{Name: "rot13", Help: "ROT13 letters",
		Fn: func(in []byte, _ string) ([]byte, error) { return rotN(in, 13), nil }})
	register(&Op{Name: "rot", Aliases: []string{"rotn", "caesar-shift"}, Help: "rotate letters by N (negative to undo)",
		Arg: "N", NeedArg: true,
		Fn: func(in []byte, arg string) ([]byte, error) {
			n, err := strconv.Atoi(strings.TrimSpace(arg))
			if err != nil {
				return nil, fmt.Errorf("rot needs an integer, got %q", arg)
			}
			return rotN(in, n), nil
		}})
	register(&Op{Name: "caesar", Aliases: []string{"caesar-brute"}, Help: "brute-force all 25 Caesar shifts, best English first",
		Fn: func(in []byte, _ string) ([]byte, error) {
			type cand struct {
				shift int
				text  []byte
				score float64
			}
			var cands []cand
			for s := 1; s < 26; s++ {
				t := rotN(in, 26-s) // undo a shift of s
				cands = append(cands, cand{s, t, EnglishScore(t)})
			}
			sort.SliceStable(cands, func(i, j int) bool { return cands[i].score > cands[j].score })
			var b strings.Builder
			for _, c := range cands {
				fmt.Fprintf(&b, "shift %2d  score %5.2f  %s\n", c.shift, c.score, c.text)
			}
			return []byte(strings.TrimRight(b.String(), "\n")), nil
		}})
	register(&Op{Name: "xor", Help: "XOR with a repeating key", Arg: "KEY (text, or 0x-prefixed hex)", NeedArg: true,
		Fn: func(in []byte, arg string) ([]byte, error) {
			key, err := ParseKey(arg)
			if err != nil {
				return nil, err
			}
			out := make([]byte, len(in))
			for i, c := range in {
				out[i] = c ^ key[i%len(key)]
			}
			return out, nil
		}})
	register(&Op{Name: "bine", Aliases: []string{"tobin"}, Help: "binary encode (8-bit groups)",
		Fn: func(in []byte, _ string) ([]byte, error) {
			parts := make([]string, len(in))
			for i, c := range in {
				parts[i] = fmt.Sprintf("%08b", c)
			}
			return []byte(strings.Join(parts, " ")), nil
		}})
	register(&Op{Name: "bind", Aliases: []string{"frombin"}, Help: "binary decode (whitespace optional)",
		Fn: func(in []byte, _ string) ([]byte, error) {
			s := stripSpace(in)
			if len(s)%8 != 0 {
				return nil, fmt.Errorf("binary length %d is not a multiple of 8", len(s))
			}
			out := make([]byte, len(s)/8)
			for i := range out {
				v, err := strconv.ParseUint(s[i*8:i*8+8], 2, 8)
				if err != nil {
					return nil, fmt.Errorf("invalid binary group %q", s[i*8:i*8+8])
				}
				out[i] = byte(v)
			}
			return out, nil
		}})
	register(&Op{Name: "reverse", Aliases: []string{"rev"}, Help: "reverse bytes",
		Fn: func(in []byte, _ string) ([]byte, error) {
			out := make([]byte, len(in))
			for i, c := range in {
				out[len(in)-1-i] = c
			}
			return out, nil
		}})
	register(&Op{Name: "upper", Help: "uppercase ASCII",
		Fn: func(in []byte, _ string) ([]byte, error) { return []byte(strings.ToUpper(string(in))), nil }})
	register(&Op{Name: "lower", Help: "lowercase ASCII",
		Fn: func(in []byte, _ string) ([]byte, error) { return []byte(strings.ToLower(string(in))), nil }})
	register(&Op{Name: "md5", Help: "MD5 digest (hex)",
		Fn: func(in []byte, _ string) ([]byte, error) { s := md5.Sum(in); return hexDigest(s[:]), nil }})
	register(&Op{Name: "sha1", Help: "SHA-1 digest (hex)",
		Fn: func(in []byte, _ string) ([]byte, error) { s := sha1.Sum(in); return hexDigest(s[:]), nil }})
	register(&Op{Name: "sha256", Help: "SHA-256 digest (hex)",
		Fn: func(in []byte, _ string) ([]byte, error) { s := sha256.Sum256(in); return hexDigest(s[:]), nil }})
	register(&Op{Name: "sha512", Help: "SHA-512 digest (hex)",
		Fn: func(in []byte, _ string) ([]byte, error) { s := sha512.Sum512(in); return hexDigest(s[:]), nil }})
	register(&Op{Name: "magic", Aliases: []string{"detect"}, Help: "guess the encoding layers and show likely decodings",
		Fn: func(in []byte, _ string) ([]byte, error) { return []byte(FormatMagic(Magic(in, 3))), nil }})
}
