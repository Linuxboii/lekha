package ops

import (
	"strings"
	"testing"
)

func run(t *testing.T, chain, in string) string {
	t.Helper()
	steps, err := ParseChain(chain)
	if err != nil {
		t.Fatalf("parse %q: %v", chain, err)
	}
	out, err := Run(steps, []byte(in))
	if err != nil {
		t.Fatalf("run %q on %q: %v", chain, in, err)
	}
	return string(out)
}

func TestOps(t *testing.T) {
	cases := []struct{ chain, in, want string }{
		{"b64e", "hello world", "aGVsbG8gd29ybGQ="},
		{"b64d", "aGVsbG8gd29ybGQ=", "hello world"},
		{"b64d", "aGVsbG8gd29ybGQ", "hello world"},     // missing padding
		{"b64d", "aGVs\nbG8g d29ybGQ=", "hello world"}, // whitespace
		{"b64d", "-_-_", "\xfb\xff\xbf"},               // url-safe alphabet
		{"b64ue", "\xfb\xff\xbf", "-_-_"},
		{"b32e", "foobar", "MZXW6YTBOI======"},
		{"b32d", "MZXW6YTBOI", "foobar"},
		{"b32d", "mzxw6ytboi======", "foobar"},
		{"hexe", "Hi!", "486921"},
		{"hexd", "48 69 21", "Hi!"},
		{"hexd", "0x48:0x69:0x21", "Hi!"},
		{"hexd", `\x48\x69\x21`, "Hi!"},
		{"urle", "a b&c=d/é", "a+b%26c%3Dd%2F%C3%A9"},
		{"urld", "a+b%26c%3Dd%2F%C3%A9", "a b&c=d/é"},
		{"htmle", `<a href="x">'&'</a>`, "&lt;a href=&#34;x&#34;&gt;&#39;&amp;&#39;&lt;/a&gt;"},
		{"htmld", "&lt;b&gt; &amp; &#65;&#x42; &copy;", "<b> & AB ©"},
		{"rot13", "Hello, World!", "Uryyb, Jbeyq!"},
		{"rot13,rot13", "Hello", "Hello"},
		{"rot:3", "xyz ABC", "abc DEF"},
		{"rot:-3", "abc DEF", "xyz ABC"},
		{"rot:29", "abc", "def"},
		{"xor:key,xor:key", "secret data", "secret data"},
		{"xor:0x20", "Hello", "hELLO"},
		{"xor:0x01,hexe", "\x00\x01\x02", "010003"},
		{"bine", "AB", "01000001 01000010"},
		{"bind", "0100000101000010", "AB"},
		{"bind", "01000001 01000010", "AB"},
		{"reverse", "stressed", "desserts"},
		{"upper", "MiXeD", "MIXED"},
		{"lower", "MiXeD", "mixed"},
		{"md5", "", "d41d8cd98f00b204e9800998ecf8427e"},
		{"md5", "abc", "900150983cd24fb0d6963f7d28e17f72"},
		{"sha1", "abc", "a9993e364706816aba3e25717850c26c9cd0d89d"},
		{"sha256", "abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
		{"sha512", "abc", "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"},
		{"b64e,hexe,reverse,reverse,hexd,b64d", "round trip", "round trip"},
		{"tobase64", "x", "eA=="}, // alias
	}
	for _, c := range cases {
		if got := run(t, c.chain, c.in); got != c.want {
			t.Errorf("%s(%q) = %q, want %q", c.chain, c.in, got, c.want)
		}
	}
}

func TestErrors(t *testing.T) {
	bad := []struct{ chain, in string }{
		{"hexd", "abc"},
		{"hexd", "zz"},
		{"b64d", "a"},
		{"bind", "0101"},
		{"bind", "0101010x"},
		{"urld", "%zz"},
		{"rot:abc", "x"},
		{"xor:0xZZ", "x"},
	}
	for _, c := range bad {
		steps, err := ParseChain(c.chain)
		if err != nil {
			continue
		}
		if _, err := Run(steps, []byte(c.in)); err == nil {
			t.Errorf("%s(%q): expected error", c.chain, c.in)
		}
	}
	for _, chain := range []string{"nope", "xor", "rot", "", ",,"} {
		if _, err := ParseChain(chain); err == nil {
			t.Errorf("ParseChain(%q): expected error", chain)
		}
	}
}

func TestChainEscapes(t *testing.T) {
	steps, err := ParseChain(`xor:a\,b, hexe`)
	if err != nil {
		t.Fatal(err)
	}
	if steps[0].Arg != "a,b" || steps[1].Op.Name != "hexe" {
		t.Fatalf("bad parse: %+v", steps)
	}
	// "=" works as the argument separator too.
	if got := run(t, "rot=1", "a"); got != "b" {
		t.Fatalf("rot=1 gave %q", got)
	}
}

func TestCaesarBrute(t *testing.T) {
	out := run(t, "caesar", "Wkh txlfn eurzq ira mxpsv ryhu wkh odcb grj")
	first := strings.SplitN(out, "\n", 2)[0]
	if !strings.Contains(first, "shift  3") || !strings.Contains(first, "The quick brown fox") {
		t.Fatalf("best candidate wrong: %q", first)
	}
	if n := strings.Count(out, "\n") + 1; n != 25 {
		t.Fatalf("want 25 shifts, got %d", n)
	}
}

func TestMagic(t *testing.T) {
	cases := []struct{ in, chain, want string }{
		{"aGVsbG8gd29ybGQ=", "b64d", "hello world"},
		{"68656c6c6f20776f726c64", "hexd", "hello world"},
		{"NBSWY3DPEB3W64TMMQ======", "b32d", "hello world"},
		{"01101000 01101001 00100001", "bind", "hi!"},
		{"hello%20world%21", "urld", "hello world!"},
		// base64 of hex of the text: two layers
		{"Njg2NTZjNmM2ZjIwNzc2ZjcyNmM2NA==", "b64d,hexd", "hello world"},
		{"Gur dhvpx oebja sbk whzcf bire gur ynml qbt", "rot13", "The quick brown fox jumps over the lazy dog"},
	}
	for _, c := range cases {
		r := Magic([]byte(c.in), 3)
		if len(r.Candidates) == 0 {
			t.Errorf("magic(%q): no candidates", c.in)
			continue
		}
		best := r.Candidates[0]
		if best.ChainString() != c.chain || string(best.Output) != c.want {
			t.Errorf("magic(%q) best = %s -> %q, want %s -> %q", c.in, best.ChainString(), best.Output, c.chain, c.want)
		}
	}
	r := Magic([]byte("5f4dcc3b5aa765d61d8327deb882cf99"), 3)
	if len(r.Hints) == 0 || !strings.Contains(string(r.Hints[0]), "MD5") {
		t.Errorf("expected MD5 hint, got %v", r.Hints)
	}
	if out := FormatMagic(Magic([]byte("plain words here"), 3)); !strings.Contains(out, "no encoding detected") {
		t.Errorf("plain text: %q", out)
	}
}

func TestScoring(t *testing.T) {
	if EnglishScore([]byte("the cat sat on the mat")) <= EnglishScore([]byte("xqzj vkwq zzxq")) {
		t.Error("english should outscore gibberish")
	}
	if PrintableRatio([]byte{0, 1, 'a', 'b'}) != 0.5 {
		t.Error("printable ratio")
	}
	if Preview([]byte("a\nb\x00"), 10) != `a\nb\x00` {
		t.Error("preview escaping")
	}
}
