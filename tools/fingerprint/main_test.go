package main

import (
	"bytes"
	"encoding/json"
	"os"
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
	packages := 0
	for name, doc := range vectors {
		results, err := fingerprints([]byte(doc))
		want, carriesPackage := golden[name]
		if !carriesPackage {
			if err == nil {
				t.Errorf("%s: a fingerprint for a vector the golden file does not list", name)
			}
			continue
		}
		packages++
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if len(results) != 1 || results[0].Fingerprint != want {
			t.Errorf("%s: got %+v, want fingerprint %s", name, results, want)
		}
	}
	if packages != len(golden) || packages != 5 {
		t.Errorf("%d package vectors checked, golden file lists %d", packages, len(golden))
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
	for doc, want := range map[string]string{
		`not json`:                             "not a transaction",
		`{"msgs":[{"@type":"/bank.MsgSend"}]}`: "no message carries a package",
		`{"msgs":[{"@type":"/vm.m_run","package":{"files":[]}}]}`: "without files",
		`{"msg":[{"package":{}}],"msgs":[{"package":{}}]}`:        "both",
	} {
		_, err := fingerprints([]byte(doc))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want an error with %q", doc, err, want)
		}
	}
}
