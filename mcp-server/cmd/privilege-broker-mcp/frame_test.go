package main

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

const (
	testID        = "0123456789abcdef0123456789abcdef"
	testRequestID = "123e4567-e89b-42d3-a456-426614174000"
)

// The Python tests of the bridge command read the same file.
func loadVectors(t testing.TB) (vectors struct {
	Requests []struct{ Name, Frame, Decision string }
	Texts    []struct{ Name, Text, Visible string }
}) {
	t.Helper()
	document, err := os.ReadFile("../../../tests/vectors/bridge_frames.json")
	if err == nil {
		err = json.Unmarshal(document, &vectors)
	}
	if err != nil || len(vectors.Requests) == 0 || len(vectors.Texts) == 0 {
		t.Fatalf("no vectors: %v", err)
	}
	return vectors
}

func decide(document string) string {
	frame, err := decodeObject([]byte(document))
	id, _ := frame["id"].(string)
	if err != nil || !frameID.MatchString(id) {
		return "no reply"
	}
	operation, _ := frame["operation"].(string)
	arguments, _ := frame["arguments"].(map[string]any)
	// Optional and information only: the bridge command accepts each value.
	delete(frame, "mcp_server_version")
	if !hasExactly(frame, "version", "id", "operation", "arguments") ||
		frame["version"] != json.Number(frameVersion) || checkArguments(operation, arguments) != nil {
		return "refuse"
	}
	return "accept"
}

func TestSharedVectors(t *testing.T) {
	vectors := loadVectors(t)
	for _, row := range vectors.Requests {
		if got := decide(row.Frame); got != row.Decision {
			t.Errorf("%s: got %q, want %q", row.Name, got, row.Decision)
		}
	}
	for _, row := range vectors.Texts {
		if got := visibleText(row.Text, ""); got != row.Visible {
			t.Errorf("%s: got %q, want %q", row.Name, got, row.Visible)
		}
	}
}

// An accepted document stays the same when it is written and read again.
func FuzzDecodeObject(f *testing.F) {
	for _, row := range loadVectors(f).Requests {
		f.Add([]byte(row.Frame))
	}
	f.Fuzz(func(t *testing.T, document []byte) {
		object, err := decodeObject(document)
		if err != nil {
			return
		}
		written, err := json.Marshal(object)
		if err != nil {
			t.Fatalf("%q: %v", document, err)
		}
		again, err := decodeObject(written)
		if err != nil || !reflect.DeepEqual(again, object) {
			t.Fatalf("%q became %q: %v", document, written, err)
		}
	})
}

func TestNewFrameIsAccepted(t *testing.T) {
	arguments := map[string]any{"action": "ct.start", "ct_id": json.Number("7001"), "reason": `"$(id)" --help <&>`}
	frame, id, err := newFrame("request", arguments)
	if err != nil || decide(string(frame)) != "accept" || !strings.Contains(string(frame), id) {
		t.Fatalf("frame %s, error %v", frame, err)
	}
	if _, second, _ := newFrame("request", arguments); second == id {
		t.Error("the ID is not random")
	}
}

func TestDecodeObjectRefuses(t *testing.T) {
	for name, document := range map[string]string{
		"invalid UTF-8":            "{\"a\": \"\xff\"}",
		"high surrogate alone":     `{"a": "\ud83dx"}`,
		"low surrogate alone":      `{"a": "\ude00"}`,
		"surrogates in wrong turn": `{"a": "\ude00\ud83d"}`,
		"duplicate in a list":      `{"a": [{"b": 1, "\u0062": 2}]}`,
		"deep nesting":             `{"a": ` + strings.Repeat("[", 100) + strings.Repeat("]", 100) + `}`,
	} {
		if _, err := decodeObject([]byte(document)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	object, err := decodeObject([]byte(`{"a": "\ud83d\ude00 \\ud800", "A": 1e400}`))
	if err != nil || object["a"] != `😀 \ud800` || object["A"] != json.Number("1e400") {
		t.Errorf("got %v, error %v", object, err)
	}
}

func TestParseReply(t *testing.T) {
	frame := func(members string) string { return `{"version": 1, "id": "` + testID + `", ` + members + `}` }
	long := strings.Repeat("ż", maxMessage)
	for _, row := range []struct{ name, operation, document, want string }{
		{"ok", "status", frame(`"outcome": "ok", "result": {}`), "ok"},
		{"refused", "request", frame(`"outcome": "refused", "message": "` + long + `"`), "refused"},
		{"failed", "status", frame(`"outcome": "failed"`), "failed"},
		{"unknown", "request", frame(`"outcome": "unknown"`), "unknown"},
		{"failed for a create call", "request", frame(`"outcome": "failed"`), ""},
		{"unknown for a status call", "status", frame(`"outcome": "unknown"`), ""},
		{"long message", "request", frame(`"outcome": "refused", "message": "` + long + `x"`), ""},
		{"message is a number", "request", frame(`"outcome": "refused", "message": 1`), ""},
		{"result is a list", "status", frame(`"outcome": "ok", "result": []`), ""},
		{"message with ok", "status", frame(`"outcome": "ok", "result": {}, "message": "x"`), ""},
		{"other outcome", "request", frame(`"outcome": "done"`), ""},
		{"name in other letter case", "request", frame(`"Outcome": "unknown"`), ""},
		{"duplicate outcome", "request", frame(`"outcome": "refused", "message": "x", "outcome": "unknown"`), ""},
		{"two replies", "status", strings.Repeat(frame(`"outcome": "failed"`), 2), ""},
		{"other version", "status", strings.Replace(frame(`"outcome": "failed"`), "1", "2", 1), ""},
		{"other ID", "status", strings.Replace(frame(`"outcome": "failed"`), "0123", "3210", 1), ""},
		{"empty", "request", "", ""},
	} {
		answer, err := parseReply([]byte(row.document), row.operation, testID)
		if answer.outcome != row.want || (err == nil) != (row.want != "") {
			t.Errorf("%s: got %q, error %v", row.name, answer.outcome, err)
		}
	}
}

func TestVisibleResultKeepsOutputLines(t *testing.T) {
	got, _ := json.Marshal(visibleResult(map[string]any{
		"stdout": "a\n\tb\x1b\u200b", "error": "a\nb", "list": []any{"\r", json.Number("1"), nil, true},
		"nested": map[string]any{"stdout": "a\nb", "x\u202e": "y"},
	}))
	want := `{"error":"a⟦U+000A⟧b","list":["⟦U+000D⟧",1,null,true],` +
		`"nested":{"stdout":"a⟦U+000A⟧b","x⟦U+202E⟧":"y"},"stdout":"a\n\tb⟦U+001B⟧⟦U+200B⟧"}`
	if string(got) != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}
