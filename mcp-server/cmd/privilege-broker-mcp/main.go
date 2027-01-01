// Command privilege-broker-mcp lets an MCP client request a typed operation and
// read its status over stdio. In default command mode it holds no credential and
// runs privilege-broker-bridge. In PVE_MCP_MODE=direct it reads explicit mTLS
// client key, certificate and CA files and calls the broker over HTTPS directly.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// The release build sets the version.
var version = "development"

func validHTTPSURL(raw string) bool {
	parsed, err := url.Parse(raw)
	return err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil &&
		!strings.ContainsAny(raw, "?#")
}

// loadConfiguration reads the environment for command (default) or direct mTLS mode.
func loadConfiguration(getenv func(string) string) (caller, error) {
	mode := getenv("PVE_MCP_MODE")
	if mode == "" || mode == "command" {
		return loadCommandConfiguration(getenv)
	}
	if mode == "direct" {
		return loadDirectConfiguration(getenv)
	}
	return nil, errors.New("PVE_MCP_MODE must be command or direct")
}

func loadCommandConfiguration(getenv func(string) string) (*bridge, error) {
	var argv []string
	var problems []error
	err := json.Unmarshal([]byte(getenv("PVE_MCP_COMMAND")), &argv)
	if err != nil || len(argv) == 0 || !filepath.IsAbs(argv[0]) || slices.Contains(argv, "") {
		problems = append(problems, errors.New(
			"PVE_MCP_COMMAND must be a JSON list of strings that starts with an absolute path"))
	}
	publicURL := strings.TrimRight(getenv("PVE_BROKER_PUBLIC_URL"), "/")
	if !validHTTPSURL(publicURL) {
		problems = append(problems, errors.New("PVE_BROKER_PUBLIC_URL must be an https:// URL"))
	}
	if len(problems) > 0 {
		return nil, errors.Join(problems...)
	}
	return &bridge{command: newCommand(argv, callTimeout), publicURL: publicURL, version: version}, nil
}

func loadDirectConfiguration(getenv func(string) string) (*directClient, error) {
	var problems []error
	if getenv("PVE_MCP_COMMAND") != "" {
		problems = append(problems, errors.New("PVE_MCP_COMMAND must not be set in direct mode"))
	}
	brokerURL := strings.TrimRight(getenv("PVE_BROKER_URL"), "/")
	if !validHTTPSURL(brokerURL) {
		problems = append(problems, errors.New("PVE_BROKER_URL must be an https:// URL"))
	}
	publicURL := strings.TrimRight(getenv("PVE_BROKER_PUBLIC_URL"), "/")
	if !validHTTPSURL(publicURL) {
		problems = append(problems, errors.New("PVE_BROKER_PUBLIC_URL must be an https:// URL"))
	}
	paths := make([]string, 3)
	for i, name := range []string{"PVE_BROKER_CLIENT_CERT", "PVE_BROKER_CLIENT_KEY", "PVE_BROKER_CA_CERT"} {
		if paths[i] = getenv(name); !filepath.IsAbs(paths[i]) {
			problems = append(problems, errors.New(name+" must be an absolute path"))
		}
	}
	requester := strings.TrimSpace(getenv("PVE_MCP_REQUESTER"))
	if requester == "" || utf8.RuneCountInString(requester) > 100 {
		problems = append(problems, errors.New("PVE_MCP_REQUESTER must be 1-100 characters"))
	}
	if len(problems) > 0 {
		return nil, errors.Join(problems...)
	}
	return newDirectClient(directConfig{
		brokerURL: brokerURL, publicURL: publicURL,
		certPath: paths[0], keyPath: paths[1], caPath: paths[2],
		requester: requester, timeout: callTimeout,
	})
}

func main() {
	log.SetFlags(0)
	log.SetPrefix("privilege-broker-mcp: ")
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		fmt.Println(version)
		return
	}
	if len(os.Args) > 1 {
		fmt.Fprintln(os.Stderr, "usage: privilege-broker-mcp [--version]\n\n"+
			"Serve the approval bridge over MCP on stdio. Configuration comes from the environment only.")
		os.Exit(2)
	}
	configured, err := loadConfiguration(os.Getenv)
	if err != nil {
		log.Print(err)
		os.Exit(2)
	}
	if err := newServer(configured).Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		log.Fatal(err)
	}
}
