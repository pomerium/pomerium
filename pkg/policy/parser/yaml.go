package parser

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"gopkg.in/yaml.v3"
)

// CheckYAML reports an expression that starts with an unquoted "!". YAML reads
// that as a tag, and drops it from "! device.approved" without an error, so the
// rule would mean the opposite of what it says.
func CheckYAML(src []byte) error {
	lines := bytes.Split(src, []byte("\n"))
	dec := yaml.NewDecoder(bytes.NewReader(src))
	for {
		var doc yaml.Node
		if err := dec.Decode(&doc); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return err
		}
		if err := checkNode(&doc, lines); err != nil {
			return err
		}
	}
}

func checkNode(n *yaml.Node, lines [][]byte) error {
	if n.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(n.Content); i += 2 {
			key, v := n.Content[i], n.Content[i+1]
			if key.Kind == yaml.AliasNode {
				key = key.Alias
			}
			if _, err := ActionFromValue(String(key.Value)); err != nil {
				continue
			}
			if v.Kind == yaml.AliasNode {
				v = v.Alias
			}
			if v.Kind == yaml.ScalarNode && tagged(v, lines) {
				return fmt.Errorf("line %d: quote the %s expression; YAML reads an unquoted \"!\" as a tag", v.Line, key.Value)
			}
		}
	}
	for _, c := range n.Content {
		if err := checkNode(c, lines); err != nil {
			return err
		}
	}
	return nil
}

// tagged looks at the source because the node does not record a lone "!".
func tagged(n *yaml.Node, lines [][]byte) bool {
	if n.Line < 1 || n.Line > len(lines) {
		return false
	}
	text := []rune(string(lines[n.Line-1]))
	if n.Column < 1 || n.Column > len(text) {
		return false
	}
	rest := string(text[n.Column-1:])
	for i := n.Line; ; i++ {
		// an anchor, a comment or a line break can come before the tag
		rest = strings.TrimLeft(rest, " \t\r")
		if strings.HasPrefix(rest, "&") {
			_, rest, _ = strings.Cut(strings.ReplaceAll(rest, "\t", " "), " ")
			rest = strings.TrimLeft(rest, " \r")
		}
		if rest != "" && !strings.HasPrefix(rest, "#") {
			return strings.HasPrefix(rest, "!") && !strings.HasPrefix(rest, "!!str ")
		}
		if i >= len(lines) {
			return false
		}
		rest = string(lines[i])
	}
}
