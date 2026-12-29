package main

import (
	"fmt"
	"os"
)

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "fatal:", err)
		panic(err)
	}
}

func main() {
	switch os.Args[1] {
	case "cmp":
		n := 5
		if len(os.Args) > 4 {
			fmt.Sscan(os.Args[4], &n)
		}
		if !cmdCmp(os.Args[2], os.Args[3], n) {
			os.Exit(1)
		}
	case "ask":
		fmt.Print(askText(os.Args[2], os.Args[3]))
	case "vrps":
		cmdVRPs(os.Args[2], os.Args[3], os.Args[4], os.Args[5])
	case "run":
		cmdRun(os.Args[2], os.Args[3], os.Args[4], os.Args[5], os.Args[6], os.Args[7] == "snaps")
	case "soak":
		var h float64
		fmt.Sscan(os.Args[6], &h)
		cmdSoak(os.Args[2], os.Args[3], os.Args[4], os.Args[5], h, os.Args[7])
	case "prep":
		cmdPrep(os.Args[2], os.Args[3], os.Args[4:])
	case "peers":
		cmdPeers(os.Args[2])
	}
}
