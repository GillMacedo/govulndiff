// Command fakegovulncheck stands in for govulncheck in the -record tests,
// which can't download the vulnerability database. It checks that it was
// called with -format json, writes the file named by FAKE_REPORT (gunzipped
// if needed) to standard output, cut to FAKE_CUT bytes if that is set, and
// exits with FAKE_EXIT.
package main

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"strconv"
)

func main() {
	if len(os.Args) < 3 || os.Args[1] != "-format" || os.Args[2] != "json" {
		fmt.Fprintln(os.Stderr, "fakegovulncheck: want -format json first, got", os.Args[1:])
		os.Exit(2)
	}
	if name := os.Getenv("FAKE_REPORT"); name != "" {
		data, err := os.ReadFile(name)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		if len(data) > 1 && data[0] == 0x1f && data[1] == 0x8b {
			zr, err := gzip.NewReader(bytes.NewReader(data))
			if err == nil {
				data, err = io.ReadAll(zr)
			}
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(2)
			}
		}
		if c := os.Getenv("FAKE_CUT"); c != "" {
			n, _ := strconv.Atoi(c)
			data = data[:n]
		}
		os.Stdout.Write(data)
	}
	if msg := os.Getenv("FAKE_STDERR"); msg != "" {
		fmt.Fprintln(os.Stderr, msg)
	}
	code, _ := strconv.Atoi(os.Getenv("FAKE_EXIT"))
	os.Exit(code)
}
