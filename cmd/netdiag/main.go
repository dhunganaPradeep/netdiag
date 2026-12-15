// Command netdiag pinpoints where a connection fails.
package main

import (
	"os"

	"github.com/dhunganapradeep/netdiag/internal/app"
)

func main() {
	os.Exit(app.Run(os.Args[1:], os.Stdout, os.Stderr))
}
