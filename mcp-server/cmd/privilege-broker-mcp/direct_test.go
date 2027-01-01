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
	var statusBody atomic.Value
	statusBody.Store(fmt.Sprintf(`{"request_id":%q,"status":"pending","execution_state":"not_executed","execution_mode":"pull"}`, testRequestID))
	mux := http.NewServeMux()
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
