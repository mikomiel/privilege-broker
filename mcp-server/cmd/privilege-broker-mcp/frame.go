package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	frameVersion = "1"
	maxDepth     = 32
	maxMessage   = 2048
	maxReason    = 500
)

var (
	errDocument = errors.New("not one valid JSON object")
	errReply    = errors.New("the reply is not valid")

	frameID     = regexp.MustCompile(`^[0-9a-f]{32}$`)
	requestID   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	positiveInt = regexp.MustCompile(`^[1-9][0-9]{0,17}$`)

	actions = []string{"ct.reboot", "ct.shutdown", "ct.snapshot", "ct.snapshot_prune", "ct.start", "ct.stop"}
	states  = []string{"pending", "succeeded", "failed", "error", "unknown", "denied", "cancelled", "expired"}
)

// decodeObject reads exactly one JSON object. Other than encoding/json it
// refuses duplicate names, invalid UTF-8 and lone surrogates, and it keeps the
// letter case of names and the exact text of numbers.
func decodeObject(document []byte) (map[string]any, error) {
	if !utf8.Valid(document) || !json.Valid(document) || loneSurrogate(document) {
		return nil, errDocument
	}
	decoder := json.NewDecoder(bytes.NewReader(document))
	decoder.UseNumber()
	value, err := decodeValue(decoder, 0)
	if err != nil {
		return nil, err
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, errDocument
	}
	return object, nil
}

func decodeValue(decoder *json.Decoder, depth int) (any, error) {
	token, err := decoder.Token()
	if err != nil || depth > maxDepth {
		return nil, errDocument
	}
	switch token {
	case json.Delim('['):
		list := []any{}
		for decoder.More() {
			value, err := decodeValue(decoder, depth+1)
			if err != nil {
				return nil, err
			}
			list = append(list, value)
		}
		_, err = decoder.Token()
		return list, err
	case json.Delim('{'):
		object := map[string]any{}
		for decoder.More() {
			token, err := decoder.Token()
			name, ok := token.(string)
			if _, duplicate := object[name]; err != nil || !ok || duplicate {
				return nil, errDocument
			}
			if object[name], err = decodeValue(decoder, depth+1); err != nil {
				return nil, err
			}
		}
		_, err = decoder.Token()
		return object, err
	}
	return token, nil
}

// loneSurrogate finds an escape such as \ud800 without its partner, which
// encoding/json replaces silently. The document must be valid JSON.
func loneSurrogate(document []byte) bool {
	escape := func(i int) uint64 {
		if i+6 > len(document) || document[i] != '\\' || document[i+1] != 'u' {
			return 0
		}
		unit, _ := strconv.ParseUint(string(document[i+2:i+6]), 16, 16)
		return unit
	}
	for i := 0; i < len(document); i++ {
		if document[i] != '\\' {
			continue
		}
		switch unit := escape(i); {
		case unit >= 0xd800 && unit < 0xdc00:
			if low := escape(i + 6); low < 0xdc00 || low > 0xdfff {
				return true
			}
			i += 11
		case unit >= 0xdc00 && unit <= 0xdfff:
			return true
		default:
			i++ // The escaped character can be a backslash.
		}
	}
	return false
}

func hasExactly(object map[string]any, names ...string) bool {
	for _, name := range names {
		if _, ok := object[name]; !ok {
			return false
		}
	}
	return len(object) == len(names)
}

// checkArguments applies the rules of the bridge command before it starts.
func checkArguments(operation string, arguments map[string]any) error {
	switch operation {
	case "request":
		action, _ := arguments["action"].(string)
		container, _ := arguments["ct_id"].(json.Number)
		reason, _ := arguments["reason"].(string)
		switch {
		case !hasExactly(arguments, "action", "ct_id", "reason"):
			return errors.New("the arguments are not valid")
		case !slices.Contains(actions, action):
			return errors.New("action must be one of " + strings.Join(actions, ", "))
		case !positiveInt.MatchString(container.String()):
			return errors.New("ct_id must be a positive integer")
		case strings.TrimSpace(reason) == "" || utf8.RuneCountInString(reason) > maxReason:
			return errors.New("reason must be 1-500 characters")
		}
		return nil
	case "status":
		id, _ := arguments["request_id"].(string)
		if !hasExactly(arguments, "request_id") || !requestID.MatchString(id) {
			return errors.New("request_id must be a canonical UUID")
		}
		return nil
	}
	return errors.New("the operation is not supported")
}

// newFrame returns one checked request frame and its random ID.
func newFrame(operation string, arguments map[string]any) (frame []byte, id string, err error) {
	return newFrameFrom("", operation, arguments)
}

// newFrameFrom also gives the version of this server, unless it is empty. It is
// information for the operator, and the bridge command decides nothing with it.
func newFrameFrom(
	serverVersion, operation string, arguments map[string]any,
) (frame []byte, id string, err error) {
	if err := checkArguments(operation, arguments); err != nil {
		return nil, "", err
	}
	random := make([]byte, 16)
	rand.Read(random) // It never returns an error; see crypto/rand.
	id = hex.EncodeToString(random)
	members := map[string]any{
		"version": json.Number(frameVersion), "id": id, "operation": operation, "arguments": arguments,
	}
	if serverVersion != "" {
		members["mcp_server_version"] = serverVersion
	}
	frame, err = json.Marshal(members)
	return frame, id, err
}

type reply struct {
	outcome string
	message string
	result  map[string]any
}

// parseReply checks the complete reply to the frame with this ID.
func parseReply(document []byte, operation, id string) (reply, error) {
	object, err := decodeObject(document)
	if err != nil {
		return reply{}, err
	}
	if object["version"] != json.Number(frameVersion) || object["id"] != id {
		return reply{}, errReply
	}
	outcome, _ := object["outcome"].(string)
	members := []string{"version", "id", "outcome"}
	valid := false
	answer := reply{outcome: outcome}
	switch outcome {
	case "ok":
		members = append(members, "result")
		answer.result, valid = object["result"].(map[string]any)
	case "refused":
		members = append(members, "message")
		answer.message, valid = object["message"].(string)
		valid = valid && utf8.RuneCountInString(answer.message) <= maxMessage
	case "failed":
		valid = operation == "status"
	case "unknown":
		valid = operation == "request"
	}
	if !valid || !hasExactly(object, members...) {
		return reply{}, errReply
	}
	return answer, nil
}

// checkResult checks the result of an ok reply. A create result must name the
// approval page of the configured broker, not a page that the command selects.
func checkResult(operation string, result map[string]any, publicURL string) error {
	state, _ := result["status"].(string)
	if operation == "status" {
		if !slices.Contains(states, state) {
			return errReply
		}
		return nil
	}
	id, _ := result["request_id"].(string)
	expires, _ := result["expires_at"].(json.Number)
	if !hasExactly(result, "request_id", "status", "expires_at", "approval_url") ||
		!requestID.MatchString(id) || state != "pending" || !positiveInt.MatchString(expires.String()) ||
		result["approval_url"] != publicURL+"/v1/broker/requests/"+id+"/approval" {
		return errReply
	}
	return nil
}
