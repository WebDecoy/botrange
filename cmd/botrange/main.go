package main

import (
	"fmt"
	"os"

	"github.com/webdecoy/botrange/internal/cli"
)

func main() {
	if err := cli.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "botrange:", err)
		os.Exit(1)
	}
}
