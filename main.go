// Command lekha chains encoding, decoding and hashing operations.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/Linuxboii/lekha/ops"
)

const version = "1.0.0"

func usage(w io.Writer) {
	fmt.Fprint(w, `lekha - chainable encode/decode/hash operations

usage:
  lekha --ops "b64d,hexe" [text ...]     input from args
  echo -n data | lekha --ops sha256       input from stdin
  lekha --ops magic -i blob.txt           guess the encoding
  lekha --list                            list operations

flags:
`)
	flag.CommandLine.SetOutput(w)
	flag.PrintDefaults()
}

type result struct {
	Ops       []string `json:"ops"`
	InputLen  int      `json:"input_bytes"`
	OutputLen int      `json:"output_bytes"`
	Output    string   `json:"output"`
	OutputHex string   `json:"output_hex,omitempty"`
	Error     string   `json:"error,omitempty"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("lekha", flag.ContinueOnError)
	fs.SetOutput(stderr)
	opsSpec := fs.String("ops", "", "comma-separated chain, e.g. \"b64d,xor:key,hexe\" (args after ':')")
	inFile := fs.String("i", "", "read input from file instead of args/stdin")
	outFile := fs.String("o", "", "write raw output bytes to file")
	list := fs.Bool("list", false, "list available operations")
	raw := fs.Bool("raw", false, "keep input exactly as given (do not strip one trailing newline)")
	noNL := fs.Bool("n", false, "do not print a trailing newline")
	asJSON := fs.Bool("json", false, "print a JSON result object")
	noColor := fs.Bool("no-color", false, "disable ANSI colour")
	showVersion := fs.Bool("version", false, "print version")
	fs.Usage = func() {
		flag.CommandLine = fs
		usage(stderr)
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	color := !*noColor && os.Getenv("NO_COLOR") == "" && isTerminal(stdout)

	if *showVersion {
		fmt.Fprintln(stdout, "lekha", version)
		return 0
	}
	if *list {
		printList(stdout, color)
		return 0
	}
	if *opsSpec == "" {
		fmt.Fprintln(stderr, "error: --ops is required (or --list)")
		return 2
	}
	steps, err := ops.ParseChain(*opsSpec)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}

	var input []byte
	switch {
	case *inFile != "":
		input, err = os.ReadFile(*inFile)
	case fs.NArg() > 0:
		input = []byte(strings.Join(fs.Args(), " "))
	default:
		input, err = io.ReadAll(stdin)
	}
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	if !*raw && *inFile == "" {
		input = trimOneNewline(input)
	}

	out, err := ops.Run(steps, input)
	if *asJSON {
		res := result{InputLen: len(input)}
		for _, s := range steps {
			res.Ops = append(res.Ops, s.Raw)
		}
		if err != nil {
			res.Error = err.Error()
		} else {
			res.OutputLen = len(out)
			if utf8.Valid(out) {
				res.Output = string(out)
			} else {
				res.Output = ops.Preview(out, len(out))
				res.OutputHex = fmt.Sprintf("%x", out)
			}
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		if err != nil {
			return 1
		}
		return 0
	}
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	if *outFile != "" {
		if err := os.WriteFile(*outFile, out, 0o644); err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		return 0
	}
	stdout.Write(out)
	if !*noNL {
		fmt.Fprintln(stdout)
	}
	return 0
}

func trimOneNewline(b []byte) []byte {
	if n := len(b); n > 0 && b[n-1] == '\n' {
		b = b[:n-1]
		if n := len(b); n > 0 && b[n-1] == '\r' {
			b = b[:n-1]
		}
	}
	return b
}

func printList(w io.Writer, color bool) {
	bold := func(s string) string {
		if color {
			return "\033[1m" + s + "\033[0m"
		}
		return s
	}
	for _, op := range ops.List() {
		name := op.Name
		if op.Arg != "" {
			name += ":" + strings.Fields(op.Arg)[0]
		}
		aliases := ""
		if len(op.Aliases) > 0 {
			aliases = " (also: " + strings.Join(op.Aliases, ", ") + ")"
		}
		fmt.Fprintf(w, "  %s%s  %s%s\n", bold(fmt.Sprintf("%-10s", name)), "", op.Help, aliases)
	}
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}
