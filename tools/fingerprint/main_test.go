package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	vectorsFile = "../../tests/vectors/sign_docs.json"
	// goldenFile holds, per vector, the fingerprint the device shows. The
	// device's parser is checked against the same file in host-tests.
	goldenFile = "../../tests/vectors/fingerprints.json"
)

func loadVectors(t *testing.T) map[string]string {
	t.Helper()
	raw, err := os.ReadFile(vectorsFile)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Vectors []struct {
			Name      string `json:"name"`
			SignBytes string `json:"sign_bytes"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, v := range doc.Vectors {
		out[v.Name] = v.SignBytes
	}
	return out
}

// carriesPackage reports whether a sign doc holds a package message, without
// the code under test.
func carriesPackage(t *testing.T, signDoc string) bool {
	t.Helper()
	var doc struct {
		Msgs []map[string]json.RawMessage `json:"msgs"`
	}
	if err := json.Unmarshal([]byte(signDoc), &doc); err != nil {
		t.Fatal(err)
	}
	for _, m := range doc.Msgs {
		switch string(m["@type"]) {
		case `"/vm.m_addpkg"`, `"/vm.m_run"`:
			return true
		}
	}
	return false
}

func TestFingerprintsMatchTheDevice(t *testing.T) {
	raw, err := os.ReadFile(goldenFile)
	if err != nil {
		t.Fatal(err)
	}
	var golden map[string]string
	if err := json.Unmarshal(raw, &golden); err != nil {
		t.Fatal(err)
	}
	vectors := loadVectors(t)
	for name := range golden {
		if _, ok := vectors[name]; !ok {
			t.Errorf("%s: in the golden file, but not a vector", name)
		}
	}
	checked := 0
	for name, doc := range vectors {
		results, err := fingerprints([]byte(doc))
		want, listed := golden[name]
		if !carriesPackage(t, doc) {
			if listed {
				t.Errorf("%s: in the golden file, but the vector carries no package", name)
			}
			if err == nil {
				t.Errorf("%s: a fingerprint for a vector without a package: %+v", name, results)
			}
			continue
		}
		if !listed {
			t.Errorf("%s: carries a package, but the golden file does not list it", name)
			continue
		}
		checked++
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if len(results) != 1 || results[0].Fingerprint != want {
			t.Errorf("%s: got %+v, want fingerprint %s", name, results, want)
		}
	}
	if checked == 0 {
		t.Error("no package vector was checked")
	}
}

// A tx as gnokey writes it names its messages "msg"; the fingerprint is the
// same as for the sign doc of that tx.
func TestTxAndSignDocAgree(t *testing.T) {
	signDoc := loadVectors(t)["addpkg"]
	var d map[string]json.RawMessage
	if err := json.Unmarshal([]byte(signDoc), &d); err != nil {
		t.Fatal(err)
	}
	tx, err := json.Marshal(map[string]json.RawMessage{"msg": d["msgs"], "memo": d["memo"]})
	if err != nil {
		t.Fatal(err)
	}
	fromDoc, err := fingerprints([]byte(signDoc))
	if err != nil {
		t.Fatal(err)
	}
	fromTx, err := fingerprints(tx)
	if err != nil {
		t.Fatal(err)
	}
	if fromTx[0] != fromDoc[0] {
		t.Errorf("tx %+v, sign doc %+v", fromTx[0], fromDoc[0])
	}

	var out bytes.Buffer
	if err := run(nil, bytes.NewReader(tx), &out); err != nil {
		t.Fatal(err)
	}
	want := "message 1  /vm.m_addpkg  gno.land/r/demo/hello\n" +
		"  files:       2 (122 bytes)\n" +
		"  fingerprint: " + fromDoc[0].Fingerprint + "\n"
	if out.String() != want {
		t.Errorf("printed:\n%s\nwant:\n%s", out.String(), want)
	}
}

func TestEveryPackageMessageIsReported(t *testing.T) {
	doc := `{"msgs":[` +
		`{"@type":"/bank.MsgSend"},` +
		`{"@type":"/vm.m_run","package":{"path":"","files":[{"name":"a.gno","body":"x"}]}},` +
		`{"@type":"/vm.m_addpkg","package":{"path":"p","files":[{"name":"a.gno","body":"y"}]}}]}`
	results, err := fingerprints([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 || results[0].Index != 2 || results[1].Index != 3 {
		t.Fatalf("got %+v", results)
	}
	if results[0].Fingerprint == results[1].Fingerprint {
		t.Error("different bodies, same fingerprint")
	}
	// Order and names are part of the fingerprint.
	a, b := file{"a.gno", "1"}, file{"b.gno", "2"}
	if Fingerprint([]file{a, b}) == Fingerprint([]file{b, a}) {
		t.Error("the order of files does not change the fingerprint")
	}
	if Fingerprint([]file{{"ab", "c"}}) == Fingerprint([]file{{"a", "bc"}}) {
		t.Error("a name and a body run together")
	}
}

func TestRefusals(t *testing.T) {
	const pkg = `"package":{"path":"p","files":[{"name":"a.gno","body":"x"}]}`
	const good = `{"@type":"/vm.m_addpkg",` + pkg + `}`
	for doc, want := range map[string]string{
		`not json`:                             "not a transaction",
		`[` + good + `]`:                       "not a transaction",
		`{"memo":""}`:                          `neither "msg" nor "msgs"`,
		`{"msgs":{}}`:                          "not an array",
		`{"msgs":[]}`:                          "no message carries a package",
		`{"msgs":[{"@type":"/bank.MsgSend"}]}`: "no message carries a package",
		`{"msgs":[{"@type":"/bank.MsgSend",` + pkg + `}]}`: "no message carries a package",

		`{"msg":[` + good + `],"msgs":[` + good + `]}`: "both",
		`{"msg":[],"msgs":[` + good + `]}`:             "both",
		`{"msg":[` + good + `],"msgs":[]}`:             "both",
		`{"msg":null,"msgs":[` + good + `]}`:           "both",

		`{"msgs":[` + good + `,7]}`:             "message 2: not an object",
		`{"msgs":[` + good + `,null]}`:          "message 2: not an object",
		`{"msgs":[` + good + `,{` + pkg + `}]}`: `message 2: no "@type"`,
		`{"msgs":[` + good + `,{"@type":7}]}`:   `message 2: no "@type"`,

		`{"msgs":[` + good + `,{"@type":"/vm.m_addpkg"}]}`:                                                "message 2 (/vm.m_addpkg): no package",
		`{"msgs":[{"@type":"/vm.m_run"},` + good + `]}`:                                                   "message 1 (/vm.m_run): no package",
		`{"msgs":[` + good + `,{"@type":"/vm.m_run","package":null}]}`:                                    "message 2 (/vm.m_run): no package",
		`{"msgs":[` + good + `,{"@type":"/vm.m_run","package":"p"}]}`:                                     "malformed package",
		`{"msgs":[` + good + `,{"@type":"/vm.m_run","package":{}}]}`:                                      "without files",
		`{"msgs":[{"@type":"/vm.m_run","package":{"files":[]}}]}`:                                         "without files",
		`{"msgs":[{"@type":"/vm.m_run","package":{"files":{}}}]}`:                                         "malformed package",
		`{"msgs":[{"@type":"/vm.m_run","package":{"files":[null]}}]}`:                                     "file 1: no name or no body",
		`{"msgs":[{"@type":"/vm.m_run","package":{"files":[{"name":"a.gno"}]}}]}`:                         "file 1: no name or no body",
		`{"msgs":[{"@type":"/vm.m_run","package":{"files":[{"name":"a.gno","body":"x"},{"body":"x"}]}}]}`: "file 2: no name or no body",
		`{"msgs":[{"@type":"/vm.m_run","package":{"files":[{"name":"a.gno","body":null}]}}]}`:             "file 1: no name or no body",
		`{"msgs":[{"@type":"/vm.m_run","package":{"files":[{"name":"a.gno","body":7}]}}]}`:                "malformed package",
	} {
		results, err := fingerprints([]byte(doc))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %+v, %v, want an error with %q", doc, results, err, want)
		}
	}
}

// failingWriter fails one write, the one after `before` others, and no other.
type failingWriter struct{ before int }

var errDiskFull = errors.New("disk full")

func (w *failingWriter) Write(p []byte) (int, error) {
	w.before--
	if w.before == -1 {
		return 0, errDiskFull
	}
	return len(p), nil
}

func TestWriteErrorsAreReturned(t *testing.T) {
	doc := loadVectors(t)["addpkg"]
	var whole strings.Builder
	if err := run(nil, strings.NewReader(doc), &whole); err != nil {
		t.Fatal(err)
	}
	lines := strings.Count(whole.String(), "\n")
	if lines != 3 {
		t.Fatalf("%d lines printed, want 3", lines)
	}
	for before := range lines {
		err := run(nil, strings.NewReader(doc), &failingWriter{before: before})
		if !errors.Is(err, errDiskFull) {
			t.Errorf("writer failing after %d writes: got %v", before, err)
		}
	}
}

func TestInputLimit(t *testing.T) {
	doc := []byte(loadVectors(t)["addpkg"])
	atLimit, overLimit := int64(len(doc)), int64(len(doc)-1)
	path := filepath.Join(t.TempDir(), "tx.json")
	if err := os.WriteFile(path, doc, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{"stdin": nil, "file": {path}} {
		got, err := load(args, bytes.NewReader(doc), atLimit)
		if err != nil || !bytes.Equal(got, doc) {
			t.Errorf("%s, at the limit: %v", name, err)
		}
		_, err = load(args, bytes.NewReader(doc), overLimit)
		if err == nil || !strings.Contains(err.Error(), "larger than") {
			t.Errorf("%s, one byte over the limit: got %v", name, err)
		}
	}
}

func TestArguments(t *testing.T) {
	if err := run([]string{"a", "b"}, strings.NewReader(""), io.Discard); err == nil || !strings.Contains(err.Error(), "usage") {
		t.Errorf("two arguments: got %v", err)
	}
	missing := filepath.Join(t.TempDir(), "missing.json")
	if err := run([]string{missing}, strings.NewReader(""), io.Discard); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a missing file: got %v", err)
	}
}
