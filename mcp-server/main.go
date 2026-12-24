// Command privilege-broker-mcp will let an MCP client request a typed operation
// and read its status through the privilege-broker-bridge command.
//
// The server is not implemented yet. This program only gives the Go checks code
// to work on, and it fails so that no client can use it by mistake.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "privilege-broker-mcp: not implemented yet")
	os.Exit(1)
}
