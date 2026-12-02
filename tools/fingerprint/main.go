// Command fingerprint prints the package fingerprint the Gno.land Ledger app
// shows when it signs a /vm.m_addpkg or /vm.m_run message, so that the two can
// be compared on a machine the user trusts.
//
// It reads the transaction as gnokey writes it (a tx, with a "msg" list) or as
// the device signs it (a sign doc, with a "msgs" list), from a file or from
// standard input, and prints one fingerprint per message that carries a
// package. The fingerprint covers the files exactly as that JSON holds them:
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

type file struct {
	Name string `json:"name"`
	Body string `json:"body"`
}

type message struct {
	Type    string `json:"@type"`
	Package *struct {
		Name  string `json:"name"`
		Path  string `json:"path"`
		Files []file `json:"files"`
	} `json:"package"`
}

// document is a tx ("msg") or a sign doc ("msgs").
type document struct {
	Msg  []message `json:"msg"`
	Msgs []message `json:"msgs"`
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

// fingerprints returns one result per message of doc that carries a package.
func fingerprints(doc []byte) ([]result, error) {
	var d document
	if err := json.Unmarshal(doc, &d); err != nil {
		return nil, fmt.Errorf("not a transaction or a sign doc: %w", err)
	}
	if len(d.Msg) > 0 && len(d.Msgs) > 0 {
		return nil, errors.New(`both "msg" and "msgs" are present`)
	}
	var out []result
	for i, m := range append(d.Msg, d.Msgs...) {
		if m.Package == nil {
			continue
		}
		if len(m.Package.Files) == 0 {
			return nil, fmt.Errorf("message %d: a package without files", i+1)
		}
		size := 0
		for _, f := range m.Package.Files {
			size += len(f.Body)
		}
		out = append(out, result{
			Index:       i + 1,
			Type:        m.Type,
			Path:        m.Package.Path,
			Files:       len(m.Package.Files),
			Bytes:       size,
			Fingerprint: Fingerprint(m.Package.Files),
		})
	}
	if len(out) == 0 {
		return nil, errors.New("no message carries a package")
	}
	return out, nil
}

func run(args []string, stdin io.Reader, stdout io.Writer) error {
	var doc []byte
	var err error
	switch len(args) {
	case 0:
		doc, err = io.ReadAll(stdin)
	case 1:
		doc, err = os.ReadFile(args[0])
	default:
		return errors.New("usage: fingerprint [tx.json]   (or the JSON on standard input)")
	}
	if err != nil {
		return err
	}
	results, err := fingerprints(doc)
	if err != nil {
		return err
	}
	for _, r := range results {
		fmt.Fprintf(stdout, "message %d  %s  %s\n", r.Index, r.Type, r.Path)
		fmt.Fprintf(stdout, "  files:       %d (%d bytes)\n", r.Files, r.Bytes)
		fmt.Fprintf(stdout, "  fingerprint: %s\n", r.Fingerprint)
	}
	return nil
}

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "fingerprint:", err)
		os.Exit(1)
	}
}
