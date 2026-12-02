// Command fingerprint prints the package fingerprint the Gno.land Ledger app
// shows when it signs a /vm.m_addpkg or /vm.m_run message, so that the two can
// be compared on a machine the user trusts.
//
// It reads the transaction as gnokey writes it (a tx, with a "msg" list) or as
// the device signs it (a sign doc, with a "msgs" list), from a file or from
// standard input, at most 64 MiB of it, and prints one fingerprint per
// /vm.m_addpkg or /vm.m_run message. The fingerprint covers the files exactly
// as that JSON holds them:
//
//	SHA-256( for each file, in order: u32be(len(name)) | name | SHA-256(body) )
//
// docs/APDU.md is the definition. It is not gno's PackageContentHash.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

// maxInput bounds the document, which is held in memory whole.
const maxInput = 64 << 20

const (
	typeAddPackage = "/vm.m_addpkg"
	typeRun        = "/vm.m_run"
)

type file struct {
	Name string
	Body string
}

// result is what the device shows for one package message.
type result struct {
	Index       int // of the message, from 1 as the device numbers them
	Type        string
	Path        string
	Files       int
	Bytes       int
	Fingerprint string
}

// Fingerprint is the device's fingerprint of files, in the order given.
func Fingerprint(files []file) string {
	whole := sha256.New()
	for _, f := range files {
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(f.Name)))
		body := sha256.Sum256([]byte(f.Body))
		whole.Write(length[:])
		whole.Write([]byte(f.Name))
		whole.Write(body[:])
	}
	return hex.EncodeToString(whole.Sum(nil))
}

// object returns the members of a JSON object, refusing a key that repeats.
func object(raw json.RawMessage) (map[string]json.RawMessage, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return nil, err
	}
	if members == nil {
		return nil, errors.New("not an object")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(members))
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return nil, err
		}
		name, _ := key.(string)
		if seen[name] {
			return nil, fmt.Errorf("the key %q is repeated", name)
		}
		seen[name] = true
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, err
		}
	}
	return members, nil
}

// text returns the string held under key, which must be present.
func text(members map[string]json.RawMessage, key string) (string, error) {
	raw, ok := members[key]
	if !ok {
		return "", fmt.Errorf("no %q", key)
	}
	var s string
	if raw[0] != '"' || json.Unmarshal(raw, &s) != nil {
		return "", fmt.Errorf("%q is not a string", key)
	}
	if !pairedSurrogates(raw) {
		return "", fmt.Errorf("%q holds an unpaired surrogate escape", key)
	}
	return s, nil
}

// escapedUnit returns the UTF-16 unit a \uXXXX escape at the start of s spells.
func escapedUnit(s []byte) (rune, bool) {
	if len(s) < 6 || s[0] != '\\' || s[1] != 'u' {
		return 0, false
	}
	unit, err := strconv.ParseUint(string(s[2:6]), 16, 16)
	return rune(unit), err == nil
}

// pairedSurrogates reports whether every surrogate escape of a JSON string is
// half of a pair. The decoder turns any other into U+FFFD, which is other text.
func pairedSurrogates(raw []byte) bool {
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			continue
		}
		unit, ok := escapedUnit(raw[i:])
		if !ok {
			i++
			continue
		}
		i += 5
		if !utf16.IsSurrogate(unit) {
			continue
		}
		low, ok := escapedUnit(raw[i+1:])
		if !ok || utf16.DecodeRune(unit, low) == utf8.RuneError {
			return false
		}
		i += 6
	}
	return true
}

// onlyKeys refuses a member of an object that is not one of allowed.
func onlyKeys(members map[string]json.RawMessage, allowed ...string) error {
	for key := range members {
		if !slices.Contains(allowed, key) {
			return fmt.Errorf("an unknown key %q", key)
		}
	}
	return nil
}

// messages returns the one message list of doc: "msg" in a tx, "msgs" in a sign doc.
func messages(doc []byte) ([]json.RawMessage, error) {
	root, err := object(doc)
	if err != nil {
		return nil, fmt.Errorf("not a transaction or a sign doc: %w", err)
	}
	msg, isTx := root["msg"]
	msgs, isSignDoc := root["msgs"]
	switch {
	case isTx && isSignDoc:
		return nil, errors.New(`both "msg" and "msgs" are present`)
	case !isTx && !isSignDoc:
		return nil, errors.New(`not a transaction or a sign doc: neither "msg" nor "msgs" is present`)
	case isSignDoc:
		msg = msgs
	}
	var list []json.RawMessage
	if err := json.Unmarshal(msg, &list); err != nil {
		return nil, fmt.Errorf("the message list is not an array: %w", err)
	}
	return list, nil
}

// fileOf returns a file of a package, which holds a body and a name and nothing else.
func fileOf(raw json.RawMessage) (file, error) {
	members, err := object(raw)
	if err != nil {
		return file{}, err
	}
	if err := onlyKeys(members, "body", "name"); err != nil {
		return file{}, err
	}
	name, err := text(members, "name")
	if err != nil {
		return file{}, err
	}
	body, err := text(members, "body")
	if err != nil {
		return file{}, err
	}
	return file{Name: name, Body: body}, nil
}

// packageOf returns the path and files of a package message's "package".
func packageOf(raw json.RawMessage) (string, []file, error) {
	if raw == nil || string(raw) == "null" {
		return "", nil, errors.New("no package")
	}
	pkg, err := object(raw)
	if err != nil {
		return "", nil, fmt.Errorf("a malformed package: %w", err)
	}
	if err := onlyKeys(pkg, "files", "name", "path", "type"); err != nil {
		return "", nil, fmt.Errorf("a malformed package: %w", err)
	}
	if _, err := text(pkg, "name"); err != nil {
		return "", nil, fmt.Errorf("a malformed package: %w", err)
	}
	path, err := text(pkg, "path")
	if err != nil {
		return "", nil, fmt.Errorf("a malformed package: %w", err)
	}
	if kind, ok := pkg["type"]; ok {
		if _, err := object(kind); err != nil {
			return "", nil, fmt.Errorf(`a malformed package: "type": %w`, err)
		}
	}
	var list []json.RawMessage
	if err := json.Unmarshal(pkg["files"], &list); pkg["files"] != nil && err != nil {
		return "", nil, errors.New(`a malformed package: "files" is not an array`)
	}
	if len(list) == 0 {
		return "", nil, errors.New("a package without files")
	}
	files := make([]file, 0, len(list))
	for i, raw := range list {
		f, err := fileOf(raw)
		if err != nil {
			return "", nil, fmt.Errorf("file %d: %w", i+1, err)
		}
		files = append(files, f)
	}
	return path, files, nil
}

// fingerprints returns one result per /vm.m_addpkg or /vm.m_run message of doc.
func fingerprints(doc []byte) ([]result, error) {
	if !utf8.Valid(doc) {
		return nil, errors.New("the input is not valid UTF-8")
	}
	list, err := messages(doc)
	if err != nil {
		return nil, err
	}
	var out []result
	for i, raw := range list {
		m, err := object(raw)
		if err != nil {
			return nil, fmt.Errorf("message %d: %w", i+1, err)
		}
		typ, err := text(m, "@type")
		if err != nil || typ == "" {
			return nil, fmt.Errorf(`message %d: no "@type"`, i+1)
		}
		if typ != typeAddPackage && typ != typeRun {
			continue
		}
		path, files, err := packageOf(m["package"])
		if err != nil {
			return nil, fmt.Errorf("message %d (%s): %w", i+1, typ, err)
		}
		size := 0
		for _, f := range files {
			size += len(f.Body)
		}
		out = append(out, result{
			Index:       i + 1,
			Type:        typ,
			Path:        path,
			Files:       len(files),
			Bytes:       size,
			Fingerprint: Fingerprint(files),
		})
	}
	if len(out) == 0 {
		return nil, errors.New("no message carries a package")
	}
	return out, nil
}

// printable returns s as it is when it is plain ASCII that cannot be mistaken
// for anything else on a terminal, and as a quoted Go string otherwise.
func printable(s string) string {
	plain := s != ""
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < ' ' || c > '~' || c == '"' || c == '\\' {
			plain = false
		}
	}
	if plain {
		return s
	}
	return strconv.QuoteToASCII(s)
}

// read returns all of r, or an error if it holds more than limit bytes.
func read(r io.Reader, limit int64) ([]byte, error) {
	doc, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(doc)) > limit {
		return nil, fmt.Errorf("the input is larger than %d bytes", limit)
	}
	return doc, nil
}

// load reads the document from the file args names, or from stdin without one.
func load(args []string, stdin io.Reader, limit int64) ([]byte, error) {
	switch len(args) {
	case 0:
		return read(stdin, limit)
	case 1:
		f, err := os.Open(args[0])
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return read(f, limit)
	default:
		return nil, errors.New("usage: fingerprint [tx.json]   (or the JSON on standard input)")
	}
}

func run(args []string, stdin io.Reader, stdout io.Writer) error {
	doc, err := load(args, stdin, maxInput)
	if err != nil {
		return err
	}
	results, err := fingerprints(doc)
	if err != nil {
		return err
	}
	for _, r := range results {
		if _, err := fmt.Fprintf(stdout, "message %d  %s  %s\n", r.Index, printable(r.Type), printable(r.Path)); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(stdout, "  files:       %d (%d bytes)\n", r.Files, r.Bytes); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(stdout, "  fingerprint: %s\n", r.Fingerprint); err != nil {
			return err
		}
	}
	return nil
}

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "fingerprint:", err)
		os.Exit(1)
	}
}
