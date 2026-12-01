package web

import (
	"crypto/sha256"
	"encoding/xml"
	"fmt"
	"io"
	"strings"
	"testing"
)

func TestCanonicalWordmarkAsset(t *testing.T) {
	if got := fmt.Sprintf("%x", sha256.Sum256([]byte(WordmarkSVG))); got != "4807cd389a9f6919b7b395f254947f5290cc5f38989ea3281d3eb4b36903220e" {
		t.Fatalf("wordmark differs from the pinned branding asset: %s", got)
	}
	decoder := xml.NewDecoder(strings.NewReader(WordmarkSVG))
	decoder.Strict = false
	decoder.AutoClose = xml.HTMLAutoClose
	decoder.Entity = xml.HTMLEntity
	wordmarks, paths := 0, 0
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		element, ok := token.(xml.StartElement)
		if !ok {
			continue
		}
		if element.Name.Local == "svg" {
			for _, attribute := range element.Attr {
				if attribute.Name.Local == "aria-label" && attribute.Value == "comail" {
					wordmarks++
				}
			}
		}
		if element.Name.Local == "path" {
			paths++
		}
	}
	if wordmarks != 1 || paths != 6 {
		t.Fatalf("rendered %d canonical wordmarks and %d glyphs; want 1 and 6", wordmarks, paths)
	}
}
