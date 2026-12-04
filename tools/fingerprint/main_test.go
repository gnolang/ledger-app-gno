package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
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
		`{"@type":"/vm.m_run","package":{"files":[{"body":"x","name":"a.gno"}],"name":"main","path":""}},` +
		`{"@type":"/vm.m_addpkg","package":{"files":[{"body":"y","name":"a.gno"}],"name":"p","path":"p"}}]}`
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

// packageMessage is a message of the given type around a package's members.
func packageMessage(typ, members string) string {
	return `{"@type":"` + typ + `","package":{` + members + `}}`
}

func TestRefusals(t *testing.T) {
	const pkg = `"package":{"files":[{"body":"x","name":"a.gno"}],"name":"p","path":"p"}`
	const good = `{"@type":"/vm.m_addpkg",` + pkg + `}`
	const files = `"files":[{"body":"x","name":"a.gno"}]`
	run := func(members string) string { return `{"msgs":[` + packageMessage("/vm.m_run", members) + `]}` }
	for doc, want := range map[string]string{
		`not json`:                             "not a transaction",
		`[` + good + `]`:                       "not a transaction",
		`null`:                                 "not a transaction or a sign doc: not an object",
		`{"memo":""}`:                          `neither "msg" nor "msgs"`,
		`{"msgs":{}}`:                          "not an array",
		`{"msgs":[]}`:                          "no message carries a package",
		`{"msgs":[{"@type":"/bank.MsgSend"}]}`: "no message carries a package",
		`{"msgs":[{"@type":"/bank.MsgSend",` + pkg + `}]}`: "no message carries a package",

		`{"msg":[` + good + `],"msgs":[` + good + `]}`: "both",
		`{"msg":[],"msgs":[` + good + `]}`:             "both",
		`{"msg":[` + good + `],"msgs":[]}`:             "both",
		`{"msg":null,"msgs":[` + good + `]}`:           "both",

		`{"msgs":[` + good + `,7]}`:                                    "message 2: ",
		`{"msgs":[` + good + `,null]}`:                                 "message 2: not an object",
		`{"msgs":[` + good + `,{` + pkg + `}]}`:                        `message 2: no "@type"`,
		`{"msgs":[` + good + `,{"@type":7}]}`:                          `message 2: no "@type"`,
		`{"msgs":[` + good + `,{"@TYPE":"/vm.m_addpkg",` + pkg + `}]}`: `message 2: no "@type"`,

		`{"msgs":[` + good + `,{"@type":"/vm.m_addpkg"}]}`:                                             "message 2 (/vm.m_addpkg): no package",
		`{"msgs":[{"@type":"/vm.m_run"},` + good + `]}`:                                                "message 1 (/vm.m_run): no package",
		`{"msgs":[` + good + `,{"@type":"/vm.m_run","package":null}]}`:                                 "message 2 (/vm.m_run): no package",
		`{"msgs":[` + good + `,{"@type":"/vm.m_run","package":"p"}]}`:                                  "malformed package",
		`{"msgs":[` + good + `,{"@type":"/vm.m_run","Package":{` + files + `,"name":"p","path":""}}]}`: "message 2 (/vm.m_run): no package",

		run(files + `,"path":""`):                                         `a malformed package: no "name"`,
		run(files + `,"name":null,"path":""`):                             `a malformed package: "name" is not a string`,
		run(files + `,"name":7,"path":""`):                                `a malformed package: "name" is not a string`,
		run(files + `,"NAME":"p","path":""`):                              `a malformed package: an unknown key "NAME"`,
		run(files + `,"name":"p"`):                                        `a malformed package: no "path"`,
		run(files + `,"name":"p","path":null`):                            `a malformed package: "path" is not a string`,
		run(files + `,"name":"p","path":["p"]`):                           `a malformed package: "path" is not a string`,
		run(files + `,"name":"p","Path":""`):                              `a malformed package: an unknown key "Path"`,
		run(`"Files":[{"body":"x","name":"a.gno"}],"name":"p","path":""`): `a malformed package: an unknown key "Files"`,
		run(files + `,"info":{},"name":"p","path":""`):                    `a malformed package: an unknown key "info"`,
		run(files + `,"name":"p","path":"","type":"MPUserProd"`):          `a malformed package: "type": `,
		run(files + `,"name":"p","path":"","type":null`):                  `a malformed package: "type": not an object`,

		run(`"name":"p","path":""`):                                                     "without files",
		run(`"files":[],"name":"p","path":""`):                                          "without files",
		run(`"files":null,"name":"p","path":""`):                                        "without files",
		run(`"files":{},"name":"p","path":""`):                                          `a malformed package: "files" is not an array`,
		run(`"files":[null],"name":"p","path":""`):                                      "file 1: not an object",
		run(`"files":["a.gno"],"name":"p","path":""`):                                   "file 1: ",
		run(`"files":[{"name":"a.gno"}],"name":"p","path":""`):                          `file 1: no "body"`,
		run(`"files":[{"body":"x","name":"a.gno"},{"body":"x"}],"name":"p","path":""`):  `file 2: no "name"`,
		run(`"files":[{"body":null,"name":"a.gno"}],"name":"p","path":""`):              `file 1: "body" is not a string`,
		run(`"files":[{"body":7,"name":"a.gno"}],"name":"p","path":""`):                 `file 1: "body" is not a string`,
		run(`"files":[{"body":"x","name":["a.gno"]}],"name":"p","path":""`):             `file 1: "name" is not a string`,
		run(`"files":[{"Body":"x","name":"a.gno"}],"name":"p","path":""`):               `file 1: an unknown key "Body"`,
		run(`"files":[{"body":"x","Name":"a.gno"}],"name":"p","path":""`):               `file 1: an unknown key "Name"`,
		run(`"files":[{"body":"x","mode":"0644","name":"a.gno"}],"name":"p","path":""`): `file 1: an unknown key "mode"`,

		`{"msgs":[` + good + `],"msgs":[` + good + `]}`:                                  `the key "msgs" is repeated`,
		`{"msgs":[{"@type":"/bank.MsgSend","@type":"/vm.m_addpkg",` + pkg + `}]}`:        `message 1: the key "@type" is repeated`,
		`{"msgs":[{"@type":"/vm.m_addpkg",` + pkg + `,` + pkg + `}]}`:                    `message 1: the key "package" is repeated`,
		run(files + `,` + files + `,"name":"p","path":""`):                               `a malformed package: the key "files" is repeated`,
		run(files + `,"name":"p","path":"a","path":"b"`):                                 `a malformed package: the key "path" is repeated`,
		run(`"files":[{"body":"x","body":"y","name":"a.gno"}],"name":"p","path":""`):     `file 1: the key "body" is repeated`,
		run(`"files":[{"body":"x","name":"a.gno","name":"b.gno"}],"name":"p","path":""`): `file 1: the key "name" is repeated`,
	} {
		results, err := fingerprints([]byte(doc))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %+v, %v, want an error with %q", doc, results, err, want)
		}
	}
}

// A package as amino writes it: its four keys, "type" among them.
func TestPackageKeys(t *testing.T) {
	const files = `"files":[{"body":"x","name":"a.gno"}]`
	for _, members := range []string{
		files + `,"name":"p","path":"gno.land/r/demo/p"`,
		files + `,"name":"p","path":"gno.land/r/demo/p","type":{"@type":"/gno.MemPackageType","value":"MPUserProd"}`,
		files + `,"name":"main","path":""`,
	} {
		doc := `{"msgs":[` + packageMessage("/vm.m_addpkg", members) + `]}`
		if _, err := fingerprints([]byte(doc)); err != nil {
			t.Errorf("%s: %v", doc, err)
		}
	}
}

func TestPathsArePrintedSafely(t *testing.T) {
	const files = `"files":[{"body":"x","name":"a.gno"}]`
	fingerprint := Fingerprint([]file{{"a.gno", "x"}})
	report := func(index, typ, path string) string {
		return "message " + index + "  " + typ + "  " + path + "\n" +
			"  files:       1 (1 bytes)\n" +
			"  fingerprint: " + fingerprint + "\n"
	}
	for path, printed := range map[string]string{
		`gno.land/r/demo/hello`: `gno.land/r/demo/hello`,
		`a b~!'`:                `a b~!'`,
		`a\u007f`:               `"a\x7f"`,
		``:                      `""`,
		`\"\"`:                  `"\"\""`,
		`a\\nb`:                 `"a\\nb"`,
		`p\n  fingerprint: 00\nmessage 9  /vm.m_addpkg  q\u001b[2K\r\u007f`: `"p\n  fingerprint: 00\nmessage 9  /vm.m_addpkg  q\x1b[2K\r\x7f"`,
		`gno.land/r/d\u00e9mo\u202e`:                                        `"gno.land/r/d\u00e9mo\u202e"`,
	} {
		doc := `{"msgs":[{"@type":"/bank.MsgSend"},` +
			packageMessage("/vm.m_addpkg", files+`,"name":"p","path":"`+path+`"`) + `,` +
			packageMessage("/vm.m_run", files+`,"name":"main","path":""`) + `]}`
		var out strings.Builder
		if err := run(nil, strings.NewReader(doc), &out); err != nil {
			t.Errorf("%s: %v", path, err)
			continue
		}
		want := report("2", "/vm.m_addpkg", printed) + report("3", "/vm.m_run", `""`)
		if out.String() != want {
			t.Errorf("%s: printed:\n%s\nwant:\n%s", path, out.String(), want)
		}
	}
	for s, want := range map[string]string{"/vm.m_run": "/vm.m_run", "/vm.m_run\x1b[1A": `"/vm.m_run\x1b[1A"`} {
		if got := printable(s); got != want {
			t.Errorf("printable(%q) = %s, want %s", s, got, want)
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

// oneFile is a sign doc deploying one file, its name and body as JSON string contents.
func oneFile(name, body string) string {
	return `{"msgs":[` + packageMessage("/vm.m_addpkg",
		`"files":[{"body":"`+body+`","name":"`+name+`"}],"name":"p","path":"gno.land/r/demo/p"`) + `]}`
}

// The fingerprint covers the decoded UTF-8 of names and bodies, as the device
// hashes them, whether the JSON spells a character raw or as an escape.
func TestDecodedTextIsHashed(t *testing.T) {
	want := func(name, body string) string {
		bodyHash := sha256.Sum256([]byte(body))
		record := binary.BigEndian.AppendUint32(nil, uint32(len(name)))
		record = append(append(record, name...), bodyHash[:]...)
		whole := sha256.Sum256(record)
		return hex.EncodeToString(whole[:])
	}
	const replacement, face = "\xef\xbf\xbd", "\xf0\x9f\x98\x80"
	for _, c := range []struct{ jsonName, jsonBody, name, body string }{
		{"a.gno", "x" + replacement + "y", "a.gno", "x" + replacement + "y"},
		{"a.gno", `x\ufffdy`, "a.gno", "x" + replacement + "y"},
		{"a.gno", `x\uFFFDy`, "a.gno", "x" + replacement + "y"},
		{"a.gno", "x" + face + "y", "a.gno", "x" + face + "y"},
		{"a.gno", `x\ud83d\ude00y`, "a.gno", "x" + face + "y"},
		{"a.gno", `\uD83D\uDE00\ud83d\ude00`, "a.gno", face + face},
		{"a.gno", `\\ud800 \\\\\ud83d\ude00 \u005cud800`, "a.gno", `\ud800 \\` + face + ` \ud800`},
		{replacement + ".gno", "x", replacement + ".gno", "x"},
		{`\ufffd.gno`, "x", replacement + ".gno", "x"},
		{`\ud83d\ude00.gno`, "x", face + ".gno", "x"},
	} {
		doc := oneFile(c.jsonName, c.jsonBody)
		results, err := fingerprints([]byte(doc))
		if err != nil {
			t.Errorf("%s: %v", doc, err)
			continue
		}
		if got, want := results[0].Fingerprint, want(c.name, c.body); got != want || results[0].Bytes != len(c.body) {
			t.Errorf("%s: got %s over %d bytes, want %s over %d", doc, got, results[0].Bytes, want, len(c.body))
		}
	}
}

func TestDamagedTextIsRefused(t *testing.T) {
	const files = `"files":[{"body":"x","name":"a.gno"}]`
	pkg := func(name, path string) string {
		return `{"msgs":[` + packageMessage("/vm.m_addpkg", files+`,"name":"`+name+`","path":"`+path+`"`) + `]}`
	}
	const invalid = "the input is not valid UTF-8"
	for doc, want := range map[string]string{
		oneFile("a.gno", "x\xffy"):        invalid,
		oneFile("a.gno", "x\xc3"):         invalid,
		oneFile("a.gno", "\xed\xa0\x80"):  invalid,
		oneFile("a\xff.gno", "x"):         invalid,
		pkg("p\xff", "gno.land/r/demo/p"): invalid,
		pkg("p", "gno.land/r/demo/\xff"):  invalid,

		oneFile("a.gno", `x\ud800`):            `file 1: "body" holds an unpaired surrogate escape`,
		oneFile("a.gno", `x\ud800y`):           `file 1: "body" holds an unpaired surrogate escape`,
		oneFile("a.gno", `\uD83D\u0041`):       `file 1: "body" holds an unpaired surrogate escape`,
		oneFile("a.gno", `\ud83d\n\ude00`):     `file 1: "body" holds an unpaired surrogate escape`,
		oneFile("a.gno", `\ud83d\\ude00`):      `file 1: "body" holds an unpaired surrogate escape`,
		oneFile("a.gno", `\ude00`):             `file 1: "body" holds an unpaired surrogate escape`,
		oneFile("a.gno", `\uDFFFx`):            `file 1: "body" holds an unpaired surrogate escape`,
		oneFile("a.gno", `\ude00\ud83d`):       `file 1: "body" holds an unpaired surrogate escape`,
		oneFile("a.gno", `\ud83d\ud83d\ude00`): `file 1: "body" holds an unpaired surrogate escape`,
		oneFile("a.gno", `\ud83d\ude00\ude00`): `file 1: "body" holds an unpaired surrogate escape`,
		oneFile("a.gno", `\\\\\ud800`):         `file 1: "body" holds an unpaired surrogate escape`,
		oneFile(`a\ud800.gno`, "x"):            `file 1: "name" holds an unpaired surrogate escape`,
		pkg(`p\udc00`, "gno.land/r/demo/p"):    `a malformed package: "name" holds an unpaired surrogate escape`,
		pkg("p", `gno.land/r/demo/\ud800`):     `a malformed package: "path" holds an unpaired surrogate escape`,
	} {
		results, err := fingerprints([]byte(doc))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %+v, %v, want an error with %q", doc, results, err, want)
		}
	}
}
