# lekha

An encoding swiss-army knife for the terminal. Chain encode, decode, XOR and hash operations in one pass, or let it guess what a blob is.

## The name

*Lekha* (लेख) is Sanskrit for writing, script or a written record. A tool for reading and rewriting text in its many scripts.

## Features

- Chainable operations: `--ops "b64d,xor:key,hexe"`
- base64 (standard and URL-safe, padding optional), base32, hex (tolerates spaces, `:`, `0x`, `\x`), URL percent encoding, HTML entities, binary
- ROT13, ROT-N, Caesar brute force ranked by English-likeness
- Repeating-key XOR with a text or `0x` hex key
- Reverse, upper, lower
- MD5, SHA-1, SHA-256, SHA-512
- `magic`: explores decoder chains up to three layers deep, ranks the readable results, and recognises hash digests, crypt hashes, JWTs, and base64 of gzip/zip data
- Input from arguments, stdin or `-i file`; output to stdout or `-o file` (raw bytes); `--json`

Go 1.22+, standard library only.

## Install

```sh
go install github.com/Linuxboii/lekha@latest
```

or from a clone:

```sh
git clone https://github.com/Linuxboii/lekha.git
cd lekha
go build .
```

## Usage

```
$ echo "hello world" | lekha --ops "b64e,hexe"
6147567362473867643239796247513d

$ lekha --ops "hexd,b64d" 6147567362473867643239796247513d
hello world

$ lekha --ops "xor:k3y,b64e" "attack at dawn"
CkcNClASS1INS1cYHF0=

$ lekha --ops "b64d,xor:k3y" CkcNClASS1INS1cYHF0=
attack at dawn

$ lekha --ops sha256 abc
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad

$ lekha --ops bine Hi
01001000 01101001
```

Guessing an encoding:

```
$ lekha --ops magic Njg2NTZjNmM2ZjIwNzc2ZjcyNmM2NA==
b64d,hexd  score 11.82  100% printable  hello world
b64d       score  5.58  100% printable  68656c6c6f20776f726c64

$ lekha --ops magic "Gur dhvpx oebja sbk"
rot13  score 11.57  100% printable  The quick brown fox

$ lekha --ops magic 5f4dcc3b5aa765d61d8327deb882cf99
hint: 32 hex chars: looks like an MD5 (or NTLM) digest
no encoding detected
```

The first column of `magic` output is a chain you can paste straight back into `--ops`.

Caesar brute force:

```
$ lekha --ops caesar "Wkh txlfn eurzq ira" | head -3
shift  3  score  6.57  The quick brown fox
shift 13  score  6.52  Jxu gkysa rhemd ven
shift 12  score  6.37  Kyv hlztb sifne wfo
```

JSON:

```
$ lekha --json --ops "urld,htmld" "%26lt%3Bscript%26gt%3B"
{
  "ops": [
    "urld",
    "htmld"
  ],
  "input_bytes": 22,
  "output_bytes": 8,
  "output": "<script>"
}
```

When the output is not valid UTF-8, JSON mode adds an `output_hex` field.

### Operations

Run `lekha --list` for the full list:

```
  b64e        base64 encode (also: base64, tobase64)
  b64d        base64 decode (padding optional, URL-safe accepted) (also: frombase64)
  b64ue       base64url encode (no padding)
  b32e        base32 encode (also: base32)
  b32d        base32 decode (padding optional)
  hexe        hex encode (lowercase) (also: tohex)
  hexd        hex decode (ignores spaces, colons, 0x and \x) (also: fromhex)
  urle        URL (percent) encode, query style
  urld        URL (percent) decode, '+' becomes space
  htmle       HTML entity encode (<>&'")
  htmld       HTML entity decode (named and numeric)
  rot13       ROT13 letters
  rot:N       rotate letters by N (negative to undo) (also: rotn, caesar-shift)
  caesar      brute-force all 25 Caesar shifts, best English first (also: caesar-brute)
  xor:KEY     XOR with a repeating key
  bine        binary encode (8-bit groups) (also: tobin)
  bind        binary decode (whitespace optional) (also: frombin)
  reverse     reverse bytes (also: rev)
  upper       uppercase ASCII
  lower       lowercase ASCII
  md5         MD5 digest (hex)
  sha1        SHA-1 digest (hex)
  sha256      SHA-256 digest (hex)
  sha512      SHA-512 digest (hex)
  magic       guess the encoding layers and show likely decodings (also: detect)
```

Arguments follow a `:` (or `=`). To put a comma inside an argument, escape it: `xor:a\,b`.

### Flags

```
--ops CHAIN   operations to apply, in order
-i FILE       read input from a file (read exactly, never trimmed)
-o FILE       write raw output bytes to a file
--raw         keep a trailing newline on stdin/arg input (by default one is stripped, so `echo x | ...` behaves)
-n            no trailing newline on output
--json        JSON result
--list        list operations
--no-color    disable colour (also honours NO_COLOR)
```

Exit codes: `0` success, `1` an operation failed (bad input), `2` usage error.

## Tests

```sh
go vet ./...
go test ./...
```

Every operation has table-driven tests, including the standard MD5/SHA test vectors and multi-layer `magic` detection.

## License

MIT, see [LICENSE](LICENSE).
