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
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
)

var (
	errRedirect     = errors.New("broker redirect refused")
	sha256Hex       = regexp.MustCompile(`^[0-9a-f]{64}$`)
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

func (d *directClient) buildRequest(ctx context.Context, op string, args map[string]any) (*http.Request, error) {
	if err := checkArguments(op, args); err != nil {
		return nil, err
	}
	if op == "status" {
		id := args["request_id"].(string)
		return http.NewRequestWithContext(ctx, http.MethodGet, d.brokerURL+"/v1/broker/requests/"+id, nil)
	}
	body, err := json.Marshal(map[string]any{
		"action": args["action"], "ct_id": args["ct_id"], "reason": args["reason"], "requester": d.requester,
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.brokerURL+"/v1/broker/requests", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", newUUIDv4())
	return req, nil
}

func (d *directClient) call(ctx context.Context, op string, args map[string]any) (result map[string]any, failed *failure) {
	uncertain := failedUnknown
	if op == "status" {
		uncertain = failedStatus
	}
	defer func() {
		if recover() != nil {
			log.Printf("%s: internal panic recovered", op)
			result, failed = nil, &uncertain
		}
	}()
	reqCtx, cancel := context.WithTimeout(context.Background(), d.timeout)
	defer cancel()
	req, err := d.buildRequest(reqCtx, op, args)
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
