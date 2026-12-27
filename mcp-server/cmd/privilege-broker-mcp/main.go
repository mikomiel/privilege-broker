// Command privilege-broker-mcp lets an MCP client request a typed operation and
// read its status. It holds no credential: for each call it starts one fixed
// command, privilege-broker-bridge, and exchanges one JSON frame with it.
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

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// The release build sets the version.
var version = "development"

// loadConfiguration reads the two settings, or returns every problem.
func loadConfiguration(getenv func(string) string) (*bridge, error) {
	var argv []string
	var problems []error
	err := json.Unmarshal([]byte(getenv("PVE_MCP_COMMAND")), &argv)
	if err != nil || len(argv) == 0 || !filepath.IsAbs(argv[0]) || slices.Contains(argv, "") {
		problems = append(problems, errors.New(
			"PVE_MCP_COMMAND must be a JSON list of strings that starts with an absolute path"))
	}
	publicURL := strings.TrimRight(getenv("PVE_BROKER_PUBLIC_URL"), "/")
	parsed, err := url.Parse(publicURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil ||
		strings.ContainsAny(publicURL, "?#") {
		problems = append(problems, errors.New("PVE_BROKER_PUBLIC_URL must be an https:// URL"))
	}
	if len(problems) > 0 {
		return nil, errors.Join(problems...)
	}
	return &bridge{command: newCommand(argv, callTimeout), publicURL: publicURL, version: version}, nil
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
