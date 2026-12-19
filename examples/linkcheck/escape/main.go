// Command linkcheck is a made-up example: it prints a page title as escaped
// HTML. It imports golang.org/x/net/html but calls none of its vulnerable
// functions.
package main

import (
	"fmt"
	"os"

	"golang.org/x/net/html"
)

func main() {
	title := "Links & <notes>"
	if len(os.Args) > 1 {
		title = os.Args[1]
	}
	fmt.Println("<h1>" + html.EscapeString(title) + "</h1>")
}
