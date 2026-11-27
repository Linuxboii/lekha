package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func cli(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, strings.NewReader(stdin), &out, &errb)
	return code, out.String(), errb.String()
}

func TestCLIStdinTrimsNewline(t *testing.T) {
	code, out, _ := cli(t, "hello\n", "--ops", "b64e")
	if code != 0 || out != "aGVsbG8=\n" {
		t.Fatalf("got %d %q", code, out)
	}
	_, out, _ = cli(t, "hello\n", "--ops", "b64e", "--raw", "-n")
	if out != "aGVsbG8K" {
		t.Fatalf("raw: %q", out)
	}
}

func TestCLIArgsAndJSON(t *testing.T) {
	code, out, _ := cli(t, "", "--json", "--ops", "xor:k", "hi")
	if code != 0 {
		t.Fatal(code)
	}
	var r result
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatal(err)
	}
	if r.OutputHex != "0302" && r.Output != "\x03\x02" {
		t.Fatalf("unexpected %+v", r)
	}
	code, out, _ = cli(t, "", "--json", "--ops", "hexd", "zz")
	if code != 1 || !strings.Contains(out, `"error"`) {
		t.Fatalf("expected json error, got %d %s", code, out)
	}
}

func TestCLIFiles(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "in.bin")
	outPath := filepath.Join(dir, "out.bin")
	os.WriteFile(in, []byte("data\n"), 0o644)
	code, _, _ := cli(t, "", "--ops", "b64e,b64d", "-i", in, "-o", outPath)
	if code != 0 {
		t.Fatal(code)
	}
	got, _ := os.ReadFile(outPath)
	if string(got) != "data\n" { // files are never trimmed
		t.Fatalf("file round trip: %q", got)
	}
}

func TestCLIUsageErrors(t *testing.T) {
	if code, _, _ := cli(t, ""); code != 2 {
		t.Errorf("no ops: %d", code)
	}
	if code, _, e := cli(t, "", "--ops", "bogus", "x"); code != 2 || !strings.Contains(e, "unknown operation") {
		t.Errorf("bogus op: %d %s", code, e)
	}
	if code, out, _ := cli(t, "", "--list"); code != 0 || !strings.Contains(out, "sha256") {
		t.Errorf("list: %d", code)
	}
}
