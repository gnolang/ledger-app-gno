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
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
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

// messages returns the one message list of doc: "msg" in a tx, "msgs" in a sign doc.
func messages(doc []byte) ([]json.RawMessage, error) {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(doc, &root); err != nil {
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

// packageOf returns the path and files of a package message's "package".
func packageOf(raw json.RawMessage) (string, []file, error) {
	if raw == nil {
		return "", nil, errors.New("no package")
	}
	var pkg *struct {
		Path  string `json:"path"`
		Files []*struct {
			Name *string `json:"name"`
			Body *string `json:"body"`
		} `json:"files"`
	}
	if err := json.Unmarshal(raw, &pkg); err != nil {
		return "", nil, fmt.Errorf("a malformed package: %w", err)
	}
	if pkg == nil {
		return "", nil, errors.New("no package")
	}
	if len(pkg.Files) == 0 {
		return "", nil, errors.New("a package without files")
	}
	files := make([]file, 0, len(pkg.Files))
	for i, f := range pkg.Files {
		if f == nil || f.Name == nil || f.Body == nil {
			return "", nil, fmt.Errorf("file %d: no name or no body", i+1)
		}
		files = append(files, file{Name: *f.Name, Body: *f.Body})
	}
	return pkg.Path, files, nil
}

// fingerprints returns one result per /vm.m_addpkg or /vm.m_run message of doc.
func fingerprints(doc []byte) ([]result, error) {
	list, err := messages(doc)
	if err != nil {
		return nil, err
	}
	var out []result
	for i, raw := range list {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(raw, &m); err != nil || m == nil {
			return nil, fmt.Errorf("message %d: not an object", i+1)
		}
		var typ string
		if err := json.Unmarshal(m["@type"], &typ); err != nil || typ == "" {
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
		if _, err := fmt.Fprintf(stdout, "message %d  %s  %s\n", r.Index, r.Type, r.Path); err != nil {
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
