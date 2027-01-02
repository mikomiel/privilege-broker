package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func writePEM(t *testing.T, dir, name, typ string, der []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func makeCert(t *testing.T, serial int64, isCA bool, ip net.IP, usage x509.ExtKeyUsage, parent *x509.Certificate, pkey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey, []byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "test"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: isCA, BasicConstraintsValid: isCA}
	if isCA {
		tmpl.KeyUsage, parent, pkey = x509.KeyUsageCertSign, tmpl, key
	} else {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{usage}
	}
	if ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, pkey)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	kder, _ := x509.MarshalECPrivateKey(key)
	return cert, key, der, kder
}

func newMTLSPaths(t *testing.T) (certPath, keyPath, caPath string, srvTLS *tls.Config) {
	t.Helper()
	dir := t.TempDir()
	ca, caKey, caDER, _ := makeCert(t, 1, true, nil, 0, nil, nil)
	_, _, srvDER, srvKey := makeCert(t, 2, false, net.ParseIP("127.0.0.1"), x509.ExtKeyUsageServerAuth, ca, caKey)
	_, _, cliDER, cliKey := makeCert(t, 3, false, nil, x509.ExtKeyUsageClientAuth, ca, caKey)
	srvCert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: srvKey}),
	)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return writePEM(t, dir, "c.pem", "CERTIFICATE", cliDER),
		writePEM(t, dir, "c.key", "EC PRIVATE KEY", cliKey),
		writePEM(t, dir, "ca.pem", "CERTIFICATE", caDER),
		&tls.Config{Certificates: []tls.Certificate{srvCert}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert}
}

func TestDirectMTLSRequestStatusAndOutcomes(t *testing.T) {
	certPath, keyPath, caPath, srvTLS := newMTLSPaths(t)
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	const testDigest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	var posts atomic.Int32
	var statusBody, listBody atomic.Value
	const validCursor = "1800000000.123e4567-e89b-42d3-a456-426614174000"
	statusBody.Store(fmt.Sprintf(`{"request_id":%q,"status":"pending","execution_state":"not_executed","execution_mode":"pull"}`, testRequestID))
	listBody.Store(fmt.Sprintf(`{"requests":[{"request_id":%q,"action":"ct.start\u200b","target_kind":"ct","target_id":7001,"execution_mode":"pull","status":"approved","execution_state":"claimed","pickup_state":"picked_up","has_result":false,"created_at":1800000000,"expires_at":1800000090,"pickup_deadline":1800000090}],"next_cursor":%q}`, testRequestID, validCursor))
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/broker/requests", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("status") == "expired" && q.Get("limit") == "1" {
			w.WriteHeader(http.StatusUnprocessableEntity)
			fmt.Fprint(w, `{"detail":"bad filter\u200b","code":"invalid_request"}`)
			return
		}
		if q.Get("limit") != "5" || q.Get("status") != "approved" || q.Get("cursor") != validCursor {
			http.Error(w, `{"detail":"unexpected query"}`, http.StatusUnprocessableEntity)
			return
		}
		fmt.Fprint(w, listBody.Load().(string))
	})
	mux.HandleFunc("POST /v1/broker/requests", func(w http.ResponseWriter, r *http.Request) {
		posts.Add(1)
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "ssh_public_key") || r.Header.Get("Idempotency-Key") == "" {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		switch {
		case strings.Contains(string(body), "refuse-me"):
			w.WriteHeader(http.StatusUnprocessableEntity)
			fmt.Fprint(w, `{"detail":"policy denied\u200b","code":"policy_refused"}`)
		case strings.Contains(string(body), "slow-drop"):
			time.Sleep(300 * time.Millisecond)
		case strings.Contains(string(body), "redir-me"):
			http.Redirect(w, r, "https://other.example.test/", http.StatusFound)
		case strings.Contains(string(body), "ssh-mode"):
			w.WriteHeader(http.StatusCreated)
			fmt.Fprintf(w, `{"request_id":%q,"status":"pending","expires_at":1800000000,"digest":%q,"poll_after_seconds":5,"execution_mode":"ssh","approval_url":"%s/v1/broker/requests/%s/approval"}`, testRequestID, testDigest, testURL, testRequestID)
		case strings.Contains(string(body), "no-mode"):
			w.WriteHeader(http.StatusCreated)
			fmt.Fprintf(w, `{"request_id":%q,"status":"pending","expires_at":1800000000,"digest":%q,"poll_after_seconds":5,"approval_url":"%s/v1/broker/requests/%s/approval"}`, testRequestID, testDigest, testURL, testRequestID)
		case strings.Contains(string(body), "bad-types"):
			w.WriteHeader(http.StatusCreated)
			fmt.Fprintf(w, `{"request_id":%q,"status":"pending","expires_at":"soon","digest":"short","poll_after_seconds":"5","execution_mode":"pull","approval_url":"%s/v1/broker/requests/%s/approval"}`, testRequestID, testURL, testRequestID)
		default:
			w.WriteHeader(http.StatusCreated)
			fmt.Fprintf(w, `{"request_id":%q,"status":"pending","expires_at":1800000000,"digest":%q,"poll_after_seconds":5,"execution_mode":"pull","approval_url":"%s/v1/broker/requests/%s/approval"}`, testRequestID, testDigest, testURL, testRequestID)
		}
	})
	mux.HandleFunc("GET /v1/broker/requests/{id}", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, statusBody.Load().(string))
	})
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = srvTLS
	srv.StartTLS()
	t.Cleanup(srv.Close)
	client, err := newDirectClient(directConfig{
		brokerURL: srv.URL, publicURL: testURL, certPath: certPath, keyPath: keyPath, caPath: caPath,
		requester: "demo-agent", timeout: 150 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	f := serve(t, client)
	if text, failed := f.call(t.Context(), t, "pve_mutation_request", createArguments); failed || !strings.Contains(text, `"execution_mode":"pull"`) || !strings.Contains(text, `"digest":"`+testDigest+`"`) {
		t.Fatalf("create failed=%v text=%s", failed, text)
	}
	refuseArgs := map[string]any{"action": "ct.start", "ct_id": 7001, "reason": "refuse-me"}
	if text, s := f.failedCall(t, "pve_mutation_request", refuseArgs); s != outcomeContent("refused") || text != textRefused+"policy denied⟦U+200B⟧" {
		t.Errorf("refused: %q %s", text, s)
	}
	posts.Store(0)
	for _, reason := range []string{"slow-drop", "redir-me", "ssh-mode", "no-mode", "bad-types"} {
		if _, s := f.failedCall(t, "pve_mutation_request", map[string]any{"action": "ct.start", "ct_id": 7001, "reason": reason}); s != outcomeContent("uncertain") {
			t.Errorf("%s: got %s, want uncertain", reason, s)
		}
	}
	if posts.Load() != 5 {
		t.Errorf("expected 5 POSTs (no retries), got %d", posts.Load())
	}
	for _, tc := range []struct {
		name, body, wantStatus, wantApproval, wantExec string
		wantErr                                        bool
	}{
		{"pending", fmt.Sprintf(`{"request_id":%q,"status":"pending","execution_state":"not_executed","execution_mode":"pull"}`, testRequestID), "pending", "pending", "not_executed", false},
		{"approved-claimed", fmt.Sprintf(`{"request_id":%q,"status":"approved","execution_state":"claimed","execution_mode":"pull","poll_after_seconds":15}`, testRequestID), "pending", "approved", "claimed", false},
		{"approved-executing", fmt.Sprintf(`{"request_id":%q,"status":"approved","execution_state":"executing","execution_mode":"pull","poll_after_seconds":15}`, testRequestID), "pending", "approved", "executing", false},
		{"succeeded", fmt.Sprintf(`{"request_id":%q,"status":"approved","execution_state":"succeeded","execution_mode":"pull","execution_report":{"verified":true,"code":"OK"},"stdout":"ok\nline\u001b"}`, testRequestID), "succeeded", "approved", "succeeded", false},
		{"failed", fmt.Sprintf(`{"request_id":%q,"status":"approved","execution_state":"failed","execution_mode":"pull","execution_report":{"verified":true,"code":"ERR"}}`, testRequestID), "failed", "approved", "failed", false},
		{"refused", fmt.Sprintf(`{"request_id":%q,"status":"approved","execution_state":"refused","execution_mode":"pull","execution_report":{"verified":true,"code":"TARGET_MOVED"}}`, testRequestID), "failed", "approved", "refused", false},
		{"uncertain", fmt.Sprintf(`{"request_id":%q,"status":"approved","execution_state":"uncertain","execution_mode":"pull","execution_report":{"verified":true,"code":"NO_UPID"}}`, testRequestID), "unknown", "approved", "uncertain", false},
		{"denied", fmt.Sprintf(`{"request_id":%q,"status":"denied","execution_state":"not_executed","execution_mode":"pull"}`, testRequestID), "denied", "denied", "not_executed", false},
		{"expired", fmt.Sprintf(`{"request_id":%q,"status":"expired","execution_state":"not_executed","execution_mode":"pull"}`, testRequestID), "expired", "expired", "not_executed", false},
		{"wrong-id", `{"request_id":"00000000-0000-4000-8000-000000000000","status":"pending","execution_state":"not_executed","execution_mode":"pull"}`, "", "", "", true},
		{"missing-id", `{"status":"pending","execution_state":"not_executed","execution_mode":"pull"}`, "", "", "", true},
	} {
		statusBody.Store(tc.body)
		if tc.wantErr {
			if _, s := f.failedCall(t, "pve_mutation_status", statusArguments); s != outcomeContent("uncertain") {
				t.Errorf("%s: got %s, want uncertain", tc.name, s)
			}
			continue
		}
		text, failed := f.call(t.Context(), t, "pve_mutation_status", statusArguments)
		var got map[string]any
		if err := json.Unmarshal([]byte(text), &got); failed || err != nil {
			t.Errorf("%s: failed=%v err=%v text=%s", tc.name, failed, err, text)
			continue
		}
		if got["status"] != tc.wantStatus || got["approval_status"] != tc.wantApproval || got["execution_state"] != tc.wantExec {
			t.Errorf("%s: got status=%v approval_status=%v execution_state=%v", tc.name, got["status"], got["approval_status"], got["execution_state"])
		}
		if tc.name == "succeeded" {
			rep, _ := got["execution_report"].(map[string]any)
			if rep["verified"] != true || rep["code"] != "OK" || !strings.Contains(text, `ok\nline⟦U+001B⟧`) {
				t.Errorf("succeeded report/stdout: %s", text)
			}
		}
	}
	if _, s := f.failedCall(t, "pve_mutation_status", map[string]any{"request_id": "../x"}); s != outcomeContent("not_sent") {
		t.Errorf("bad id: %s", s)
	}
	tools, err := f.session.ListTools(t.Context(), nil)
	if err != nil || len(tools.Tools) != 3 ||
		tools.Tools[0].Name != "pve_mutation_list" ||
		tools.Tools[1].Name != "pve_mutation_request" ||
		tools.Tools[2].Name != "pve_mutation_status" {
		t.Fatalf("tools: %v %v", tools, err)
	}
	if ann := tools.Tools[0].Annotations; !ann.ReadOnlyHint || !ann.IdempotentHint || *ann.DestructiveHint || *ann.OpenWorldHint {
		t.Errorf("list annotations: %+v", ann)
	}
	text, failed := f.call(t.Context(), t, "pve_mutation_list", map[string]any{"limit": 5, "status": "approved", "cursor": validCursor})
	if failed || !strings.Contains(text, `"status":"approved"`) || !strings.Contains(text, `"execution_state":"claimed"`) || !strings.Contains(text, `ct.start⟦U+200B⟧`) {
		t.Errorf("list ok: failed=%v text=%s", failed, text)
	}
	listBody.Store(fmt.Sprintf(`{"requests":[{"request_id":%q,"action":"ct.stop","target_kind":"vm","target_id":8001,"execution_mode":"ssh","status":"pending","execution_state":"not_executed","pickup_state":null,"has_result":false,"created_at":1800000000,"expires_at":1800000090,"pickup_deadline":null}],"next_cursor":null}`, testRequestID))
	if text, failed := f.call(t.Context(), t, "pve_mutation_list", map[string]any{"limit": 5, "status": "approved", "cursor": validCursor}); failed || !strings.Contains(text, `"pickup_state":null`) {
		t.Errorf("list null fields: failed=%v text=%s", failed, text)
	}
	if text, s := f.failedCall(t, "pve_mutation_list", map[string]any{"limit": 1, "status": "expired"}); s != outcomeContent("refused") || text != textListRefused+"bad filter⟦U+200B⟧" {
		t.Errorf("list refused: %q %s", text, s)
	}
	for _, bad := range []string{`{"requests":[],"next_cursor":"bad"}`, `{"requests":[{"request_id":"bad"}],"next_cursor":null}`, `{"next_cursor":null}`} {
		listBody.Store(bad)
		if text, s := f.failedCall(t, "pve_mutation_list", map[string]any{"limit": 5, "status": "approved", "cursor": validCursor}); s != outcomeContent("uncertain") || text != textListFailed {
			t.Errorf("list malformed %s: %q %s", bad, text, s)
		}
	}
	for _, args := range []map[string]any{{"limit": 0}, {"status": "cancelled"}, {"cursor": "bad"}} {
		if _, s := client.call(t.Context(), "list", args); s == nil || s.outcome != outcomeNotSent {
			t.Errorf("list invalid %v: %+v", args, s)
		}
	}
}

func TestDirectQueuedCallGetsFullTimeout(t *testing.T) {
	certPath, keyPath, caPath, srvTLS := newMTLSPaths(t)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(110 * time.Millisecond)
		fmt.Fprintf(w, `{"request_id":%q,"status":"pending","execution_state":"not_executed","execution_mode":"pull"}`, testRequestID)
	}))
	srv.TLS = srvTLS
	srv.StartTLS()
	t.Cleanup(srv.Close)
	client, err := newDirectClient(directConfig{
		brokerURL: srv.URL, publicURL: testURL, certPath: certPath, keyPath: keyPath, caPath: caPath,
		requester: "demo-agent", timeout: 170 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make([]*failure, 2)
	for i := range 2 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, errs[idx] = client.call(t.Context(), "status", statusArguments)
		}(i)
		time.Sleep(15 * time.Millisecond)
	}
	wg.Wait()
	if errs[0] != nil || errs[1] != nil {
		t.Fatalf("expected both queued calls to succeed with fresh timeouts, got %+v %+v", errs[0], errs[1])
	}
}

func TestLoadDirectConfiguration(t *testing.T) {
	certPath, keyPath, caPath, _ := newMTLSPaths(t)
	base := map[string]string{
		"PVE_MCP_MODE": "direct", "PVE_BROKER_URL": testURL, "PVE_BROKER_PUBLIC_URL": testURL,
		"PVE_BROKER_CLIENT_CERT": certPath, "PVE_BROKER_CLIENT_KEY": keyPath, "PVE_BROKER_CA_CERT": caPath,
		"PVE_MCP_REQUESTER": "demo-agent",
	}
	if got, err := loadConfiguration(func(k string) string { return base[k] }); err != nil {
		t.Fatalf("valid config: %v", err)
	} else if _, ok := got.(*directClient); !ok {
		t.Fatalf("got %T", got)
	}
	for k, v := range map[string]string{
		"PVE_MCP_MODE": "remote", "PVE_MCP_COMMAND": `["/bin/true"]`,
		"PVE_BROKER_URL": "http://broker.example.test", "PVE_BROKER_CA_CERT": "relative.pem",
		"PVE_MCP_REQUESTER": " ", "PVE_BROKER_CLIENT_CERT": filepath.Join(t.TempDir(), "missing.pem"),
	} {
		cfg := map[string]string{}
		for bk, bv := range base {
			cfg[bk] = bv
		}
		cfg[k] = v
		if _, err := loadConfiguration(func(n string) string { return cfg[n] }); err == nil {
			t.Errorf("%s=%q accepted", k, v)
		}
	}
}
