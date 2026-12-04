// Command pq-check reports whether domains negotiate post-quantum (hybrid ML-KEM)
// TLS key exchange. This is the starting skeleton; see PRD.md for what it will do.
package main

import (
	"fmt"
	"io"
	"os"
)

const version = "0.0.0-dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout))
}

// run is the testable entry point: it returns the process exit code.
func run(args []string, out io.Writer) int {
	if len(args) == 1 && args[0] == "--version" {
		fmt.Fprintf(out, "pq-check %s\n", version)
		return 0
	}
	fmt.Fprintln(out, "usage: pq-check <domain> (not implemented yet; see PRD.md)")
	return 2
}
