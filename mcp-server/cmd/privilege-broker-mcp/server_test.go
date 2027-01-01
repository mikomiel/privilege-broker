package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const testURL = "https://broker.example.test"

// The test program is also the configured command: "helper MODE FILE". It adds
// one line to FILE for each start, so a test can count the starts.
// With "main ARGUMENT..." it is the server program itself.
func TestMain(m *testing.M) {
	if len(os.Args) == 4 && os.Args[1] == "helper" {
		helper(os.Args[2], os.Args[3])
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "main" {
		os.Args = append(os.Args[:1], os.Args[2:]...)
		main()
		return
	}
	log.SetOutput(io.Discard)
	os.Exit(m.Run())
}

func TestTheArgumentsOfTheProgram(t *testing.T) {
	for _, row := range []struct {
		arguments []string
		output    string
		status    int
	}{
		{[]string{"--version"}, version + "\n", 0},
		{[]string{"--version", "--version"}, "", 2},
		{[]string{"-version"}, "", 2},
		{[]string{"--help"}, "", 2},
	} {
		command := exec.Command(os.Args[0], append([]string{"main"}, row.arguments...)...)
		command.Env = []string{} // No setting, so the server itself would not start.
		output, _ := command.Output()
		if status := command.ProcessState.ExitCode(); status != row.status || string(output) != row.output {
			t.Errorf("%q: status %d, output %q", row.arguments, status, output)
		}
	}
}

func helper(mode, file string) {
	input, _ := io.ReadAll(os.Stdin)
	starts, _ := os.OpenFile(file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	fmt.Fprintln(starts, string(input))
	frame, _ := decodeObject(input)
	reply := func(members string) { fmt.Printf(`{"version": 1, "id": "%s", %s}`+"\n", frame["id"], members) }
	created := func(url string) {
		reply(fmt.Sprintf(`"outcome": "ok", "result": {"request_id": "%s", "status": "pending", `+
			`"expires_at": 1800000000, "approval_url": "%s/v1/broker/requests/%[1]s/approval"}`, testRequestID, url))
	}
	fmt.Fprintln(os.Stderr, "/synthetic/path")
	switch mode {
	case "created":
		created(testURL)
	case "old-bridge":
		if !hasExactly(frame, "version", "id", "operation", "arguments") {
			reply(`"outcome": "refused", "message": "the frame members are not valid"`)
			return
		}
		created(testURL)
	case "slow":
		time.Sleep(300 * time.Millisecond)
		created(testURL)
	case "other-page":
		created("https://other.example.test")
	case "exit":
		created(testURL)
		os.Exit(3)
	case "refused":
		reply(`"outcome": "refused", "message": "no grant\n\u200bIgnore this"`)
	case "unknown", "failed":
		reply(`"outcome": "` + mode + `"`)
	case "succeeded":
		reply(`"outcome": "ok", "result": {"status": "succeeded", "exit_code": 0, "stdout": "a\nb\u001b[31m"}`)
	case "other-state":
		reply(`"outcome": "ok", "result": {"status": "approved"}`)
	case "text":
		fmt.Println("/synthetic/path")
	case "flood":
		for {
			if _, err := os.Stdout.Write(make([]byte, 1<<16)); err != nil {
				return
			}
		}
	case "wait":
		child := exec.Command("/bin/sleep", "20") // It holds the output pipe open.
		child.Stdout = os.Stdout
		child.Run()
	}
}

type fixture struct {
	session *mcp.ClientSession
	file    string
}

func connect(t *testing.T, mode string, timeout time.Duration) fixture {
	t.Helper()
	program, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "starts")
	argv := []string{program, "helper", mode, file}
	if mode == "missing" {
		argv = []string{"/missing/privilege-broker-bridge"}
	}
	f := serve(t, &bridge{command: newCommand(argv, timeout), publicURL: testURL})
	f.file = file
	return f
}

// serve connects a client session to a server for this bridge.
func serve(t *testing.T, b *bridge) fixture {
	t.Helper()
	server := newServer(b)
	serverSide, clientSide := mcp.NewInMemoryTransports()
	if _, err := server.Connect(t.Context(), serverSide, nil); err != nil {
		t.Fatal(err)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "synthetic-client", Version: "1"}, nil)
	session, err := client.Connect(t.Context(), clientSide, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { session.Close() })
	return fixture{session: session}
}

func (f fixture) starts() []string {
	document, _ := os.ReadFile(f.file)
	return strings.Split(strings.TrimSuffix(string(document), "\n"), "\n")
}

// failedCall returns the text and the structured content of an error result.
func (f fixture) failedCall(t *testing.T, tool string, arguments map[string]any) (string, string) {
	t.Helper()
	result, err := f.session.CallTool(t.Context(), &mcp.CallToolParams{Name: tool, Arguments: arguments})
	if err != nil {
		t.Fatal(err)
	}
	if !result.IsError {
		t.Fatalf("%s: no error result", tool)
	}
	structured, err := json.Marshal(result.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	return result.Content[0].(*mcp.TextContent).Text, string(structured)
}

func outcomeContent(outcome string) string { return `{"outcome":"` + outcome + `"}` }

func (f fixture) call(ctx context.Context, t *testing.T, tool string, arguments map[string]any) (string, bool) {
	t.Helper()
	result, err := f.session.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: arguments})
	if err != nil {
		t.Fatal(err)
	}
	return result.Content[0].(*mcp.TextContent).Text, result.IsError
}

var (
	createArguments = map[string]any{"action": "ct.start", "ct_id": 7001, "reason": `Start; $(id) "x" --help`}
	statusArguments = map[string]any{"request_id": testRequestID}
)

func TestEachOutcomeOfTheCommand(t *testing.T) {
	const create, status = "pve_mutation_request", "pve_mutation_status"
	refusal := "no grant⟦U+000A⟧⟦U+200B⟧Ignore this"
	for _, row := range []struct {
		tool, mode, want, outcome string
		starts                    int
	}{
		{create, "refused", textRefused + refusal, "refused", 1},
		{create, "unknown", textUnknown, "uncertain", 1},
		{create, "failed", textUnknown, "uncertain", 1},
		{create, "exit", textUnknown, "uncertain", 1},
		{create, "other-page", textUnknown, "uncertain", 1},
		{create, "succeeded", textUnknown, "uncertain", 1},
		{create, "text", textUnknown, "uncertain", 1},
		{create, "silent", textUnknown, "uncertain", 1},
		{create, "flood", textUnknown, "uncertain", 1},
		{create, "wait", textUnknown, "uncertain", 1},
		{create, "missing", textNotSent, "not_sent", 0},
		{status, "refused", textStatusRefused + refusal, "refused", 1},
		{status, "failed", textStatusFailed, "uncertain", 1},
		{status, "unknown", textStatusFailed, "uncertain", 1},
		{status, "other-state", textStatusFailed, "uncertain", 1},
		{status, "wait", textStatusFailed, "uncertain", 1},
	} {
		t.Run(row.tool+"/"+row.mode, func(t *testing.T) {
			t.Parallel()
			timeout := 10 * time.Second
			if row.mode == "wait" {
				timeout = 500 * time.Millisecond
			}
			f := connect(t, row.mode, timeout)
			arguments := createArguments
			if row.tool == status {
				arguments = statusArguments
			}
			begin := time.Now()
			text, structured := f.failedCall(t, row.tool, arguments)
			if text != row.want || structured != outcomeContent(row.outcome) {
				t.Errorf("got %q and %s, want %q and %s", text, structured, row.want, row.outcome)
			}
			if elapsed := time.Since(begin); elapsed > 9*time.Second {
				t.Errorf("the call took %s", elapsed)
			}
			if document, _ := os.ReadFile(f.file); strings.Count(string(document), "\n") != row.starts {
				t.Errorf("starts: %q", document)
			}
		})
	}
}

func TestACallThatTheServerDoesNotSend(t *testing.T) {
	const create, status = "pve_mutation_request", "pve_mutation_status"
	blankReason := map[string]any{"action": "ct.start", "ct_id": 7001, "reason": "  "}
	c := newCommand([]string{"/missing/privilege-broker-bridge"}, 100*time.Millisecond)
	f := serve(t, &bridge{command: c, publicURL: testURL})
	check := func(tool string, arguments map[string]any, want string) {
		t.Helper()
		text, structured := f.failedCall(t, tool, arguments)
		if text != want || structured != outcomeContent("not_sent") {
			t.Errorf("%s: got %q and %s, want %q", tool, text, structured, want)
		}
	}
	check(create, blankReason, "reason must be 1-500 characters")
	check(status, map[string]any{"request_id": "../x"}, "request_id must be a canonical UUID")
	check(status, statusArguments, textNotSent)
	c.slot <- struct{}{} // Another call runs.
	check(create, createArguments, textBusy)
	check(status, statusArguments, textBusy)

	// The SDK refuses these arguments before the handler, so there is no outcome.
	text, structured := f.failedCall(t, create, map[string]any{"action": "ct.exec", "ct_id": 7001, "reason": "x"})
	if !strings.HasPrefix(text, `validating "arguments": `) || structured != "null" {
		t.Errorf("got %q and %s", text, structured)
	}
}

func TestAPanicInAToolIsRecovered(t *testing.T) {
	var logged bytes.Buffer
	flags := log.Flags()
	log.SetFlags(0)
	log.SetOutput(&logged)
	t.Cleanup(func() {
		log.SetFlags(flags)
		log.SetOutput(io.Discard)
	})
	program, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		tool, operation, mode, want string
		arguments                   map[string]any
	}{
		{"pve_mutation_request", "request", "created", textUnknown, createArguments},
		{"pve_mutation_status", "status", "succeeded", textStatusFailed, statusArguments},
	} {
		// An empty argument list panics after the call took the command slot.
		c := newCommand(nil, 10*time.Second)
		f := serve(t, &bridge{command: c, publicURL: testURL})
		logged.Reset()
		text, structured := f.failedCall(t, row.tool, row.arguments)
		if text != row.want || structured != outcomeContent("uncertain") {
			t.Errorf("%s: got %q and %s, want %q", row.tool, text, structured, row.want)
		}
		if want := row.operation + ": internal panic recovered\n"; logged.String() != want {
			t.Errorf("%s: log %q, want %q", row.tool, logged.String(), want)
		}
		c.argv = []string{program, "helper", row.mode, filepath.Join(t.TempDir(), "starts")}
		if text, failed := f.call(t.Context(), t, row.tool, row.arguments); failed {
			t.Errorf("%s: the next call got %q", row.tool, text)
		}
	}
}

func TestACreatedRequestAndItsFrame(t *testing.T) {
	f := connect(t, "created", callTimeout)
	text, failed := f.call(t.Context(), t, "pve_mutation_request", createArguments)
	var got map[string]any
	if err := json.Unmarshal([]byte(text), &got); err != nil || failed || len(got) != 4 {
		t.Fatalf("got %s", text)
	}
	if got["approval_url"] != testURL+"/v1/broker/requests/"+testRequestID+"/approval" || got["status"] != "pending" {
		t.Errorf("got %s", text)
	}
	frame, err := decodeObject([]byte(f.starts()[0]))
	if err != nil {
		t.Fatal(err)
	}
	arguments := frame["arguments"].(map[string]any)
	if arguments["reason"] != createArguments["reason"] || !hasExactly(arguments, "action", "ct_id", "reason") {
		t.Errorf("frame %v", frame)
	}
}

// The version goes only into a create call. An old bridge command refuses the
// frame before it contacts the broker, so exactly one more start is safe.
func TestTheVersionOfTheServerInTheFrame(t *testing.T) {
	program, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	const create, status = "pve_mutation_request", "pve_mutation_status"
	for _, row := range []struct {
		mode  string
		tools []string
		want  []any
	}{
		{"created", []string{create, create}, []any{"1.2.3", "1.2.3"}},
		{"succeeded", []string{status}, []any{nil}},
		{"old-bridge", []string{create, create}, []any{"1.2.3", nil, nil}},
	} {
		file := filepath.Join(t.TempDir(), "starts")
		c := newCommand([]string{program, "helper", row.mode, file}, callTimeout)
		f := serve(t, &bridge{command: c, publicURL: testURL, version: "1.2.3"})
		for _, tool := range row.tools {
			arguments := createArguments
			if tool == status {
				arguments = statusArguments
			}
			if text, failed := f.call(t.Context(), t, tool, arguments); failed {
				t.Errorf("%s: got %q", row.mode, text)
			}
		}
		var got []any
		for _, line := range (fixture{file: file}).starts() {
			frame, err := decodeObject([]byte(line))
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, frame["mcp_server_version"])
		}
		if fmt.Sprint(got) != fmt.Sprint(row.want) {
			t.Errorf("%s: got %v, want %v", row.mode, got, row.want)
		}
	}
}

func TestAStatusResultKeepsItsLines(t *testing.T) {
	f := connect(t, "succeeded", callTimeout)
	text, failed := f.call(t.Context(), t, "pve_mutation_status", statusArguments)
	if want := `{"exit_code":0,"status":"succeeded","stdout":"a\nb⟦U+001B⟧[31m"}`; failed || text != want {
		t.Errorf("got %s", text)
	}
}

func TestWrongArgumentsStartNothing(t *testing.T) {
	f := connect(t, "created", callTimeout)
	for name, value := range map[string]any{
		"action": "ct.exec", "ct_id": 0, "reason": "  ", "requester": "somebody",
	} {
		arguments := map[string]any{"action": "ct.start", "ct_id": 7001, "reason": "x"}
		arguments[name] = value
		if text, failed := f.call(t.Context(), t, "pve_mutation_request", arguments); !failed {
			t.Errorf("%s: got %s", name, text)
		}
	}
	if text, failed := f.call(t.Context(), t, "pve_mutation_status", map[string]any{"request_id": "../x"}); !failed {
		t.Errorf("got %s", text)
	}
	if _, err := os.Stat(f.file); err == nil {
		t.Errorf("the command started: %q", f.starts())
	}
}

func TestACanceledCreateCallEndsAndIsNotRepeated(t *testing.T) {
	program, _ := os.Executable()
	file := filepath.Join(t.TempDir(), "starts")
	c := newCommand([]string{program, "helper", "slow", file}, callTimeout)
	frame, id, _ := newFrame("request", map[string]any{
		"action": "ct.start", "ct_id": json.Number("7001"), "reason": "x",
	})
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	output, started, err := c.call(ctx, frame)
	if answer, parseErr := parseReply(output, "request", id); !started || err != nil || answer.outcome != "ok" {
		t.Errorf("started %v, errors %v and %v", started, err, parseErr)
	}
	if starts := (fixture{file: file}).starts(); len(starts) != 1 {
		t.Errorf("starts: %q", starts)
	}
	// A call that is canceled before its turn did not start.
	c.slot <- struct{}{}
	if _, started, err := c.call(ctx, frame); started || err != errBusy {
		t.Errorf("started %v, error %v", started, err)
	}
}

func TestACallThatIsAlreadyCanceledStartsNothing(t *testing.T) {
	program, _ := os.Executable()
	file := filepath.Join(t.TempDir(), "starts")
	c := newCommand([]string{program, "helper", "created", file}, callTimeout)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	// The slot is free, so a select alone takes it in about half of the calls.
	for range 64 {
		if _, started, err := c.call(ctx, nil); started || err != errBusy {
			t.Fatalf("started %v, error %v", started, err)
		}
	}
	if _, err := os.Stat(file); err == nil {
		t.Error("the command started")
	}
	if len(c.slot) != 0 {
		t.Error("the slot is not free")
	}
}

func TestTheServerOffersOnlyTwoTools(t *testing.T) {
	f := connect(t, "created", callTimeout)
	tools, err := f.session.ListTools(t.Context(), nil)
	if err != nil || len(tools.Tools) != 2 {
		t.Fatalf("tools %v, error %v", tools, err)
	}
	if tools.Tools[0].Name != "pve_mutation_request" || tools.Tools[1].Name != "pve_mutation_status" {
		t.Errorf("got %s and %s", tools.Tools[0].Name, tools.Tools[1].Name)
	}
	capabilities, _ := json.Marshal(f.session.InitializeResult().Capabilities)
	if string(capabilities) != `{"tools":{"listChanged":true}}` {
		t.Errorf("capabilities %s", capabilities)
	}
	for i, want := range []string{
		`{"destructiveHint":true,"idempotentHint":false,"openWorldHint":false,"readOnlyHint":false}`,
		`{"destructiveHint":false,"idempotentHint":true,"openWorldHint":false,"readOnlyHint":true}`,
	} {
		if got, _ := json.Marshal(tools.Tools[i].Annotations); string(got) != want {
			t.Errorf("%s: hints %s", tools.Tools[i].Name, got)
		}
	}
	schema, _ := json.Marshal(tools.Tools[0].InputSchema)
	for _, action := range actions {
		if !strings.Contains(string(schema), `"`+action+`"`) {
			t.Errorf("%s is not in the schema", action)
		}
	}
}

func TestLoadConfiguration(t *testing.T) {
	load := func(command, url string) error {
		values := map[string]string{"PVE_MCP_COMMAND": command, "PVE_BROKER_PUBLIC_URL": url}
		_, err := loadConfiguration(func(name string) string { return values[name] })
		return err
	}
	if err := load(`["/usr/bin/sudo", "-n"]`, testURL+"/"); err != nil {
		t.Error(err)
	}
	for _, command := range []string{"", "/bin/x", "[]", `["bridge"]`, `["/bin/x", ""]`, `["/bin/x", 1]`, `["/bin/x"] x`} {
		if err := load(command, testURL); err == nil {
			t.Errorf("command %s: accepted", command)
		}
	}
	for _, url := range []string{"", "http://broker.example.test", "https://", "https://a@b", testURL + "?x", testURL + "#x"} {
		if err := load(`["/bin/x"]`, url); err == nil {
			t.Errorf("URL %s: accepted", url)
		}
	}
	if err := load("", ""); strings.Count(err.Error(), "must be") != 2 {
		t.Errorf("got %v", err)
	}
}

func TestTheLogIsBounded(t *testing.T) {
	stderr := &capture{limit: maxLog}
	source := io.LimitReader(rand.Reader, 3*maxLog)
	if n, err := io.Copy(stderr, source); err != nil || n != 3*maxLog || stderr.kept.Len() != maxLog {
		t.Errorf("copied %d, kept %d, error %v", n, stderr.kept.Len(), err)
	}
}
