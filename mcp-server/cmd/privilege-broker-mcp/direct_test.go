package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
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
	var posts atomic.Int32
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
		default:
			w.WriteHeader(http.StatusCreated)
			fmt.Fprintf(w, `{"request_id":%q,"status":"pending","expires_at":1800000000,"execution_mode":"pull",`+
				`"approval_url":"%s/v1/broker/requests/%s/approval"}`, testRequestID, testURL, testRequestID)
		}
	})
	mux.HandleFunc("GET /v1/broker/requests/{id}", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"status":"succeeded","execution_mode":"pull","stdout":"ok\nline\u001b"}`)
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
	if text, failed := f.call(t.Context(), t, "pve_mutation_request", createArguments); failed || !strings.Contains(text, `"execution_mode":"pull"`) {
		t.Fatalf("create failed=%v text=%s", failed, text)
	}
	refuseArgs := map[string]any{"action": "ct.start", "ct_id": 7001, "reason": "refuse-me"}
	if text, s := f.failedCall(t, "pve_mutation_request", refuseArgs); s != outcomeContent("refused") || text != textRefused+"policy denied⟦U+200B⟧" {
		t.Errorf("refused: %q %s", text, s)
	}
	posts.Store(0)
	if _, s := f.failedCall(t, "pve_mutation_request", map[string]any{"action": "ct.start", "ct_id": 7001, "reason": "slow-drop"}); s != outcomeContent("uncertain") || posts.Load() != 1 {
		t.Errorf("timeout: %s posts=%d", s, posts.Load())
	}
	if _, s := f.failedCall(t, "pve_mutation_request", map[string]any{"action": "ct.start", "ct_id": 7001, "reason": "redir-me"}); s != outcomeContent("uncertain") {
		t.Errorf("redirect: %s", s)
	}
	if text, failed := f.call(t.Context(), t, "pve_mutation_status", statusArguments); failed || !strings.Contains(text, `ok\nline⟦U+001B⟧`) {
		t.Errorf("status: %v %s", failed, text)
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
