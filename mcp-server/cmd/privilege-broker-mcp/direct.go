package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

var (
	errRedirect     = errors.New("broker redirect refused")
	sha256Hex       = regexp.MustCompile(`^[0-9a-f]{64}$`)
	listCursor      = regexp.MustCompile(`^[0-9]{1,15}\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	listStatuses    = []string{"pending", "approved", "denied", "expired"}
	approvalStates  = []string{"pending", "approved", "denied", "expired", "cancelled"}
	executionStates = []string{
		"not_executed", "claimed", "awaiting_report", "executing", "succeeded", "failed", "refused", "uncertain",
	}
)

type directConfig struct {
	brokerURL, publicURL, certPath, keyPath, caPath, requester string
	timeout                                                    time.Duration
}

// directClient calls the approval broker over mutual TLS on stdio.
// It disables proxies and redirects and never retries a request creation.
type directClient struct {
	brokerURL, publicURL, requester string
	timeout                         time.Duration
	http                            *http.Client
	slot                            chan struct{}
}

func newDirectClient(cfg directConfig) (*directClient, error) {
	cert, err := tls.LoadX509KeyPair(cfg.certPath, cfg.keyPath)
	if err != nil {
		return nil, fmt.Errorf("load mTLS client keypair: %w", err)
	}
	caPEM, err := os.ReadFile(cfg.caPath)
	if err != nil {
		return nil, fmt.Errorf("read broker CA bundle: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("PVE_BROKER_CA_CERT contains no valid PEM certificate")
	}
	transport := &http.Transport{
		Proxy: nil, DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}, RootCAs: pool},
	}
	return &directClient{
		brokerURL: strings.TrimRight(cfg.brokerURL, "/"), publicURL: strings.TrimRight(cfg.publicURL, "/"),
		requester: cfg.requester, timeout: cfg.timeout, slot: make(chan struct{}, 1),
		http: &http.Client{
			Timeout: cfg.timeout, Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return errRedirect },
		},
	}, nil
}

func newUUIDv4() string {
	var raw [16]byte
	rand.Read(raw[:])
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	h := hex.EncodeToString(raw[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

func (d *directClient) supportsList() bool { return true }

type preparedRequest struct {
	method, url, idempotencyKey string
	body                        []byte
}

func checkListArguments(args map[string]any) (url.Values, error) {
	query := url.Values{}
	for name, raw := range args {
		switch name {
		case "limit":
			n, ok := raw.(json.Number)
			v, err := strconv.ParseInt(n.String(), 10, 64)
			if !ok || err != nil || v < 1 || v > 100 {
				return nil, errors.New("limit must be an integer from 1 to 100")
			}
			query.Set("limit", strconv.FormatInt(v, 10))
		case "status":
			s, ok := raw.(string)
			if !ok || !slices.Contains(listStatuses, s) {
				return nil, errors.New("status must be one of " + strings.Join(listStatuses, ", "))
			}
			query.Set("status", s)
		case "cursor":
			s, ok := raw.(string)
			if !ok || !listCursor.MatchString(s) {
				return nil, errors.New("cursor must be <timestamp>.<uuid>")
			}
			query.Set("cursor", s)
		default:
			return nil, errors.New("the arguments are not valid")
		}
	}
	return query, nil
}

func (d *directClient) prepareRequest(op string, args map[string]any) (preparedRequest, error) {
	if op == "list" {
		query, err := checkListArguments(args)
		if err != nil {
			return preparedRequest{}, err
		}
		target := d.brokerURL + "/v1/broker/requests"
		if encoded := query.Encode(); encoded != "" {
			target += "?" + encoded
		}
		return preparedRequest{method: http.MethodGet, url: target}, nil
	}
	if err := checkArguments(op, args); err != nil {
		return preparedRequest{}, err
	}
	if op == "status" {
		id := args["request_id"].(string)
		return preparedRequest{method: http.MethodGet, url: d.brokerURL + "/v1/broker/requests/" + id}, nil
	}
	body, err := json.Marshal(map[string]any{
		"action": args["action"], "ct_id": args["ct_id"], "reason": args["reason"], "requester": d.requester,
	})
	if err != nil {
		return preparedRequest{}, err
	}
	return preparedRequest{
		method: http.MethodPost, url: d.brokerURL + "/v1/broker/requests",
		idempotencyKey: newUUIDv4(), body: body,
	}, nil
}

func (d *directClient) call(ctx context.Context, op string, args map[string]any) (result map[string]any, failed *failure) {
	uncertain := failedUnknown
	switch op {
	case "status":
		uncertain = failedStatus
	case "list":
		uncertain = failedList
	}
	defer func() {
		if recover() != nil {
			log.Printf("%s: internal panic recovered", op)
			result, failed = nil, &uncertain
		}
	}()
	// Validate arguments and build the payload before acquiring the slot.
	prep, err := d.prepareRequest(op, args)
	if err != nil {
		return nil, invalidCall(err)
	}
	wait, stop := context.WithTimeout(ctx, d.timeout)
	defer stop()
	select {
	case d.slot <- struct{}{}:
	case <-wait.Done():
		return nil, &failedBusy
	}
	defer func() { <-d.slot }()
	if wait.Err() != nil {
		return nil, &failedBusy
	}
	// Start the HTTP timeout after acquiring the slot so a queued call gets its full budget.
	reqCtx, cancel := context.WithTimeout(context.Background(), d.timeout)
	defer cancel()
	var bodyReader io.Reader
	if prep.body != nil {
		bodyReader = bytes.NewReader(prep.body)
	}
	req, err := http.NewRequestWithContext(reqCtx, prep.method, prep.url, bodyReader)
	if err != nil {
		return nil, invalidCall(err)
	}
	if prep.body != nil {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", prep.idempotencyKey)
	}
	resp, err := d.http.Do(req)
	if err != nil {
		log.Printf("%s: %v", op, err)
		return nil, &uncertain
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
	if err != nil || len(body) > maxReply {
		log.Printf("%s: unreadable or oversized broker reply", op)
		return nil, &uncertain
	}
	switch resp.StatusCode {
	case http.StatusBadRequest, http.StatusForbidden, http.StatusNotFound,
		http.StatusConflict, http.StatusUnprocessableEntity:
		detail := http.StatusText(resp.StatusCode)
		if obj, err := decodeObject(body); err == nil {
			if text, ok := obj["detail"].(string); ok && strings.TrimSpace(text) != "" {
				detail = text
			}
		}
		return nil, refusedCall(op, detail)
	case http.StatusOK, http.StatusCreated:
		if resp.StatusCode == http.StatusCreated && op != "request" {
			return nil, &uncertain
		}
		obj, err := decodeObject(body)
		if err != nil {
			return nil, &uncertain
		}
		if op == "list" {
			if !validDirectList(obj) {
				return nil, &uncertain
			}
			return visibleResult(obj), nil
		}
		if op == "status" {
			if !validDirectStatus(args["request_id"].(string), obj) {
				return nil, &uncertain
			}
			return visibleResult(mapDirectStatus(obj)), nil
		}
		out, ok := validDirectCreate(resp.StatusCode, obj, d.publicURL)
		if !ok {
			return nil, &uncertain
		}
		return visibleResult(out), nil
	}
	log.Printf("%s: unexpected broker status %d", op, resp.StatusCode)
	return nil, &uncertain
}

func isPosInt(v any) bool {
	n, ok := v.(json.Number)
	return ok && positiveInt.MatchString(n.String())
}

func validDirectList(obj map[string]any) bool {
	items, ok := obj["requests"].([]any)
	if !ok {
		return false
	}
	nc, hasNC := obj["next_cursor"]
	if !hasNC || (nc != nil && (func() bool { s, ok := nc.(string); return !ok || !listCursor.MatchString(s) })()) {
		return false
	}
	for _, raw := range items {
		item, ok := raw.(map[string]any)
		if !ok {
			return false
		}
		id, _ := item["request_id"].(string)
		action, _ := item["action"].(string)
		kind, _ := item["target_kind"].(string)
		mode, _ := item["execution_mode"].(string)
		status, _ := item["status"].(string)
		execState, _ := item["execution_state"].(string)
		ps, hasPS := item["pickup_state"]
		_, psIsStr := ps.(string)
		_, hasResult := item["has_result"].(bool)
		pd, hasPD := item["pickup_deadline"]
		if !requestID.MatchString(id) || action == "" || (kind != "ct" && kind != "vm") ||
			!isPosInt(item["target_id"]) || (mode != "pull" && mode != "ssh") ||
			!slices.Contains(approvalStates, status) || !slices.Contains(executionStates, execState) ||
			!hasPS || (ps != nil && !psIsStr) || !hasResult ||
			!isPosInt(item["created_at"]) || !isPosInt(item["expires_at"]) ||
			!hasPD || (pd != nil && !isPosInt(pd)) {
			return false
		}
	}
	return true
}

func validDirectStatus(requestedID string, obj map[string]any) bool {
	id, _ := obj["request_id"].(string)
	status, _ := obj["status"].(string)
	execState, _ := obj["execution_state"].(string)
	mode, _ := obj["execution_mode"].(string)
	return id == requestedID && slices.Contains(approvalStates, status) &&
		slices.Contains(executionStates, execState) && (mode == "pull" || mode == "ssh")
}

func mapDirectStatus(obj map[string]any) map[string]any {
	out := make(map[string]any, len(obj)+1)
	for k, v := range obj {
		out[k] = v
	}
	approvalStatus := obj["status"].(string)
	execState := obj["execution_state"].(string)
	out["approval_status"] = approvalStatus
	if approvalStatus == "approved" {
		switch execState {
		case "not_executed", "claimed", "awaiting_report", "executing":
			out["status"] = "pending"
		case "succeeded", "failed":
			out["status"] = execState
		case "refused":
			out["status"] = "failed"
		case "uncertain":
			out["status"] = "unknown"
		}
	}
	return out
}

func validDirectCreate(statusCode int, obj map[string]any, publicURL string) (map[string]any, bool) {
	id, _ := obj["request_id"].(string)
	status, _ := obj["status"].(string)
	expires, _ := obj["expires_at"].(json.Number)
	digest, _ := obj["digest"].(string)
	mode, _ := obj["execution_mode"].(string)
	poll, pollIsNum := obj["poll_after_seconds"].(json.Number)
	pollOK := pollIsNum && positiveInt.MatchString(poll.String())
	if !pollOK && statusCode == http.StatusOK && status != "pending" && obj["poll_after_seconds"] == nil {
		if _, present := obj["poll_after_seconds"]; present {
			pollOK = true
		}
	}
	statusOK := status == "pending" || (statusCode == http.StatusOK && slices.Contains(approvalStates, status))
	if !requestID.MatchString(id) || !statusOK || mode != "pull" || !sha256Hex.MatchString(digest) ||
		!positiveInt.MatchString(expires.String()) || !pollOK ||
		obj["approval_url"] != publicURL+"/v1/broker/requests/"+id+"/approval" {
		return nil, false
	}
	return map[string]any{
		"request_id": id, "status": status, "expires_at": expires, "digest": digest,
		"approval_url": obj["approval_url"], "poll_after_seconds": obj["poll_after_seconds"],
		"execution_mode": mode,
	}, true
}
