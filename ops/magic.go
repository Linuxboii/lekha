package ops

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// English letter frequencies (percent), used to rank candidate plaintexts.
var englishFreq = map[byte]float64{
	'e': 12.7, 't': 9.1, 'a': 8.2, 'o': 7.5, 'i': 7.0, 'n': 6.7, 's': 6.3, 'h': 6.1,
	'r': 6.0, 'd': 4.3, 'l': 4.0, 'c': 2.8, 'u': 2.8, 'm': 2.4, 'w': 2.4, 'f': 2.2,
	'g': 2.0, 'y': 2.0, 'p': 1.9, 'b': 1.5, 'v': 1.0, 'k': 0.8, 'j': 0.15, 'x': 0.15,
	'q': 0.1, 'z': 0.07,
}

// PrintableRatio is the share of bytes that are printable ASCII or common whitespace.
func PrintableRatio(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	n := 0
	for _, c := range b {
		if (c >= 0x20 && c < 0x7f) || c == '\n' || c == '\r' || c == '\t' {
			n++
		}
	}
	return float64(n) / float64(len(b))
}

// EnglishScore rates how much b looks like English text, roughly 0..10.
func EnglishScore(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var total float64
	letters, spaces, bad := 0, 0, 0
	for _, c := range b {
		lc := c | 0x20
		switch {
		case lc >= 'a' && lc <= 'z':
			total += englishFreq[lc]
			letters++
		case c == ' ':
			spaces++
		case c < 0x20 && c != '\n' && c != '\r' && c != '\t', c >= 0x7f:
			bad++
		}
	}
	n := float64(len(b))
	score := total / n                     // ~6.5 for English letters
	score += 3 * float64(spaces) / n * 5.5 // English has ~1 space per 5.5 chars
	score -= 10 * float64(bad) / n
	if letters == 0 {
		score -= 2
	}
	return score
}

var (
	reB64    = regexp.MustCompile(`^[A-Za-z0-9+/\-_]+={0,2}$`)
	reB32    = regexp.MustCompile(`^[A-Z2-7]+=*$`)
	reHex    = regexp.MustCompile(`^(0x)?([0-9a-fA-F]{2}[\s:]?)+$`)
	reBin    = regexp.MustCompile(`^([01]{8}\s*)+$`)
	reURL    = regexp.MustCompile(`%[0-9a-fA-F]{2}`)
	reEntity = regexp.MustCompile(`&(#\d+|#x[0-9a-fA-F]+|[a-zA-Z]+);`)
)

type detector struct {
	op    string
	looks func(s string) bool
}

var detectors = []detector{
	{"bind", func(s string) bool { return reBin.MatchString(s) }},
	{"hexd", func(s string) bool {
		c := strings.NewReplacer(" ", "", ":", "", "\n", "").Replace(s)
		return len(c) >= 2 && len(strings.TrimPrefix(c, "0x"))%2 == 0 && reHex.MatchString(s)
	}},
	{"b32d", func(s string) bool {
		c := stripSpace([]byte(s))
		return len(c) >= 8 && reB32.MatchString(c) && len(strings.TrimRight(c, "="))%8 != 1
	}},
	{"b64d", func(s string) bool {
		if strings.Contains(s, " ") {
			return false
		}
		c := stripSpace([]byte(s))
		return len(c) >= 4 && reB64.MatchString(c) && len(strings.TrimRight(c, "="))%4 != 1
	}},
	{"urld", func(s string) bool { return reURL.MatchString(s) }},
	{"htmld", func(s string) bool { return reEntity.MatchString(s) }},
}

// Candidate is one decoding path found by Magic.
type Candidate struct {
	Chain     []string
	Output    []byte
	Score     float64
	Printable float64
}

// ChainString renders the op chain in --ops syntax.
func (c Candidate) ChainString() string { return strings.Join(c.Chain, ",") }

// Hint describes something recognised about the raw input itself.
type Hint string

// MagicResult holds hints about the input and ranked decode candidates.
type MagicResult struct {
	Hints      []Hint
	Candidates []Candidate
}

func score(b []byte) float64 {
	p := PrintableRatio(b)
	if !utf8.Valid(b) {
		p *= 0.8
	}
	return p*5 + EnglishScore(b)
}

// Magic explores decoder chains up to depth and ranks the printable results.
func Magic(in []byte, depth int) MagicResult {
	var res MagicResult
	trimmed := strings.TrimSpace(string(in))
	res.Hints = hints(trimmed)

	seen := map[string]bool{}
	type node struct {
		chain []string
		data  []byte
	}
	frontier := []node{{nil, []byte(trimmed)}}
	for d := 0; d < depth; d++ {
		var next []node
		for _, n := range frontier {
			s := string(n.data)
			for _, det := range detectors {
				if !det.looks(s) {
					continue
				}
				op, _ := Lookup(det.op)
				out, err := op.Fn(n.data, "")
				if err != nil || len(out) == 0 || string(out) == s {
					continue
				}
				key := string(out)
				if seen[key] {
					continue
				}
				seen[key] = true
				chain := append(append([]string{}, n.chain...), det.op)
				pr := PrintableRatio(out)
				if pr < 0.75 {
					continue // binary garbage: a false detection, or not text we can show
				}
				res.Candidates = append(res.Candidates, Candidate{chain, out, score(out), pr})
				next = append(next, node{chain, out})
			}
		}
		frontier = next
	}
	// ROT13 as a final layer, only if it reads better than what we had.
	base := append([]Candidate{{nil, []byte(trimmed), score([]byte(trimmed)), PrintableRatio([]byte(trimmed))}}, res.Candidates...)
	for _, c := range base {
		if c.Printable < 0.95 {
			continue
		}
		r := rotN(c.Output, 13)
		if sr := score(r); sr > c.Score+0.5 && !seen[string(r)] {
			seen[string(r)] = true
			res.Candidates = append(res.Candidates, Candidate{append(append([]string{}, c.Chain...), "rot13"), r, sr, PrintableRatio(r)})
		}
	}
	sort.SliceStable(res.Candidates, func(i, j int) bool {
		return res.Candidates[i].Score > res.Candidates[j].Score
	})
	return res
}

func hints(s string) []Hint {
	var h []Hint
	isHex := regexp.MustCompile(`^[0-9a-fA-F]+$`).MatchString(s)
	if isHex {
		switch len(s) {
		case 32:
			h = append(h, "32 hex chars: looks like an MD5 (or NTLM) digest")
		case 40:
			h = append(h, "40 hex chars: looks like a SHA-1 digest")
		case 64:
			h = append(h, "64 hex chars: looks like a SHA-256 digest")
		case 128:
			h = append(h, "128 hex chars: looks like a SHA-512 digest")
		}
	}
	if regexp.MustCompile(`^\$(2[aby]|1|5|6|y|argon2id?)\$`).MatchString(s) {
		h = append(h, "crypt(3)-style password hash (bcrypt/md5crypt/sha512crypt/yescrypt/argon2)")
	}
	if regexp.MustCompile(`^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$`).MatchString(s) {
		h = append(h, "JWT: header and payload are base64url (try b64d on each part)")
	}
	if strings.HasPrefix(s, "H4sI") {
		h = append(h, "base64 of gzip data (H4sI prefix)")
	}
	if strings.HasPrefix(s, "UEsDB") {
		h = append(h, "base64 of a ZIP archive (UEsDB prefix)")
	}
	return h
}

// FormatMagic renders a MagicResult as text.
func FormatMagic(r MagicResult) string {
	var b strings.Builder
	for _, h := range r.Hints {
		fmt.Fprintf(&b, "hint: %s\n", h)
	}
	if len(r.Candidates) == 0 {
		b.WriteString("no encoding detected\n")
		return strings.TrimRight(b.String(), "\n")
	}
	limit := 5
	if len(r.Candidates) < limit {
		limit = len(r.Candidates)
	}
	width := 0
	for _, c := range r.Candidates[:limit] {
		if l := len(c.ChainString()); l > width {
			width = l
		}
	}
	for _, c := range r.Candidates[:limit] {
		fmt.Fprintf(&b, "%-*s  score %5.2f  %3.0f%% printable  %s\n", width, c.ChainString(), c.Score,
			c.Printable*100, Preview(c.Output, 60))
	}
	return strings.TrimRight(b.String(), "\n")
}

// Preview renders bytes as a single printable line, escaping the rest.
func Preview(b []byte, max int) string {
	var sb strings.Builder
	for i, c := range b {
		if i >= max {
			sb.WriteString("...")
			break
		}
		switch {
		case c == '\n':
			sb.WriteString(`\n`)
		case c >= 0x20 && c < 0x7f:
			sb.WriteByte(c)
		default:
			fmt.Fprintf(&sb, `\x%02x`, c)
		}
	}
	return sb.String()
}
