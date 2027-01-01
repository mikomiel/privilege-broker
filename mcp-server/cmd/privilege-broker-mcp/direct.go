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
	"strings"
	"time"
)

var errRedirect = errors.New("broker redirect refused")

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
			if checkResult("status", obj, d.publicURL) != nil {
				return nil, &uncertain
			}
			return visibleResult(obj), nil
		}
		id, _ := obj["request_id"].(string)
		state, _ := obj["status"].(string)
		expires, _ := obj["expires_at"].(json.Number)
		if !requestID.MatchString(id) || state != "pending" || !positiveInt.MatchString(expires.String()) ||
			obj["approval_url"] != d.publicURL+"/v1/broker/requests/"+id+"/approval" {
			return nil, &uncertain
		}
		out := map[string]any{"request_id": id, "status": state, "expires_at": expires, "approval_url": obj["approval_url"]}
		for _, k := range []string{"execution_mode", "digest", "poll_after_seconds"} {
			if v, ok := obj[k]; ok {
				out[k] = v
			}
		}
		return visibleResult(out), nil
	}
	log.Printf("%s: unexpected broker status %d", op, resp.StatusCode)
	return nil, &uncertain
}
