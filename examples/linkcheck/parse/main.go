// Command linkcheck is a made-up example: it prints a page title as escaped
// HTML, and the links in an HTML document read from standard input. This
// version adds the link listing, which calls html.Parse.
package main

import (
	"fmt"
	"io"
	"os"

	"golang.org/x/net/html"
)

func main() {
	title := "Links & <notes>"
	if len(os.Args) > 1 {
		title = os.Args[1]
	}
	fmt.Println("<h1>" + html.EscapeString(title) + "</h1>")
	links, err := listLinks(os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	for _, l := range links {
		fmt.Println(l)
	}
}

// listLinks returns the href of every <a> element in the document.
func listLinks(r io.Reader) ([]string, error) {
	doc, err := html.Parse(r)
	if err != nil {
		return nil, err
	}
	var links []string
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "a" {
			for _, a := range n.Attr {
				if a.Key == "href" {
					links = append(links, a.Val)
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	return links, nil
}
