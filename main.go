package main

import (
	"fmt"
	"os"
	"runtime"

	"linumerator/checks"
)

func main() {
	if runtime.GOOS == "darwin" {
		fmt.Println("[-] This build only runs the Linux checks.")
		os.Exit(1)
	}

	// The banner's "mode" line reports a low-privilege run (incomplete sudoers, cron
	// and SUID results), so no separate warning is printed here.
	checks.RunChecks()
}
