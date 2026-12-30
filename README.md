# Hashed Brownies

A learning-focused password hash cracker written in C++, in the spirit of
John the Ripper. It takes a list of target hashes and a wordlist, and reports
which words match which hashes.

This is an educational project. The hash algorithms (MD5, SHA-256) are
implemented from scratch rather than pulled from a library, so the goal is
understanding how they work, not production-grade performance or security.

## Features

- Dictionary attack: hash each word in a wordlist and compare against the targets.
- Brute force: try every combination of a charset up to a maximum length.
- Hand-written MD5 and SHA-256, verified against published test vectors.
- Pluggable hash formats behind a small `HashFormat` interface, so adding a new
  algorithm is a single new class.
- Format auto-detection by digest length (32 hex chars = MD5, 64 = SHA-256),
  with an optional `--format` override.
- Single-pass cracking: targets are loaded into a hash set, so each candidate
  is hashed once and checked against all targets at once.

## Build

Requires make and g++ with C++17 support. From the project root:

```
make -C src/make
```

This creates the `main` program in the project root. `make -C src/make clean`
removes everything that was built.

## Usage

```
./main --wordlist=<PATH> [options] <PATH_TO_HASHES>
./main --mode=brute [options] <PATH_TO_HASHES>
```

Arguments and flags can appear in any order:

- `--mode=<name>`      Attack mode: `wordlist` (default) or `brute`.
- `--wordlist=<PATH>`  Path to the wordlist file (required in wordlist mode).
- `--rules`            Wordlist mode: also try variants of each word (capitalized,
                       reversed, and with a digit 0-9 added).
- `--charset=<mask>`   Brute force: characters to try (default `?l?d`). Tokens:
                       `?l` a-z, `?u` A-Z, `?d` 0-9, `?s` symbols and space,
                       `??` a literal `?`. Quote it so the shell leaves it alone.
- `--max-len=<N>`      Brute force: longest password to try (default 6).
- `-h`, `--help`       Show the help.
- `<PATH_TO_HASHES>`   File containing the target hashes, one per line (required).
- `--format=<name>`    Hash type: `md5` or `sha256`. Optional; if omitted, the
                       format is detected from the hash length.

### Examples

Auto-detect the format:

```
./main --wordlist=data/rockyou.txt data/hashes
```

Specify the format explicitly:

```
./main --wordlist=data/rockyou.txt data/hashes --format=sha256
```

Brute force up to 4 lowercase letters and digits:

```
./main --mode=brute --charset='?l?d' --max-len=4 data/hashes
```

On a match, the plaintext password and the username are printed.

## Supported formats

| Name     | Algorithm | Digest length |
|----------|-----------|---------------|
| `md5`    | MD5       | 32 hex chars  |
| `sha256` | SHA-256   | 64 hex chars  |

Note that detection by length is a best guess; different algorithms can share a
length. Use `--format` when you know the type.

## Project structure

```
data/                   Sample hashes and wordlist
src/
  main.cpp              CLI parsing, format selection, cracking loops
  Md5Format.cpp         MD5 implementation and Md5Format class
  Sha256Format.cpp      SHA-256 implementation and Sha256Format class
  Rules.cpp             Mangling rules (word variants)
  Output.cpp            Help text and all terminal output
  headers/
    HashFormat.h        The format interface (hash, parse, digest_size)
    Md5Format.h
    Output.h
    Rules.h
    Sha256Format.h
  make/
    Makefile
  dependencies/         Generated .o and .d files (not in git)
```

See `roadmap.md` for the planned milestones (mangling rules,
salted hashes, slow hashes, and more).

## Scope

This tool is for learning, CTFs, and auditing systems you own or are authorized
to test. Only run it against hashes you have permission to crack.
