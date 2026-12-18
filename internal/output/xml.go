package output

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// secretName matches YANG leaf and attribute names that hold credentials, such
// as password, secret, key-string, community, pre-shared-key or auth-key.
// Over-matching (a <key> that is not a secret) only redacts more.
var secretName = regexp.MustCompile(`(?i)pass(?:word|wd|phrase)|secret|key|community|psk|hash|token|credential|cipher|auth`)

// RedactXML replaces the text inside any element whose name, or any
// ancestor's name, matches secretName, and the value of any attribute whose
// name matches, keeping the rest of the document byte for byte. Text that is
// not well-formed XML is refused, never passed through.
func RedactXML(s string) (string, int, error) {
	dec := xml.NewDecoder(strings.NewReader(s))
	dec.Strict = true
	var (
		out   strings.Builder
		n     int
		depth []bool // per open element: it or an ancestor is secret
		last  int64
	)
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", 0, fmt.Errorf("NETCONF reply is not well-formed XML: %w", err)
		}
		off := dec.InputOffset()
		raw := s[last:off]
		last = off
		secret := len(depth) > 0 && depth[len(depth)-1]
		switch t := tok.(type) {
		case xml.StartElement:
			el := secret || secretName.MatchString(t.Name.Local)
			depth = append(depth, el)
			for _, a := range t.Attr {
				if a.Name.Space != "xmlns" && a.Name.Local != "xmlns" && secretName.MatchString(a.Name.Local) {
					raw, n = redactedStart(t, raw), n+1
					break
				}
			}
		case xml.EndElement: // Token has checked it matches
			depth = depth[:len(depth)-1]
		case xml.CharData:
			if secret && len(bytes.TrimSpace(t)) > 0 {
				raw, n = Redacted, n+1
			}
		case xml.Comment:
			if secret {
				raw, n = "<!--"+Redacted+"-->", n+1
			}
		}
		out.WriteString(raw)
	}
	return out.String(), n, nil
}

// redactedStart rewrites a start tag with every attribute value redacted,
// keeping a self-closing tag self-closing.
// shortcut: drops namespace prefixes and declarations from that one tag;
// YANG data puts no secrets in attributes, so this should never run on a real reply.
func redactedStart(t xml.StartElement, raw string) string {
	var b strings.Builder
	b.WriteString("<" + t.Name.Local)
	for _, a := range t.Attr {
		if a.Name.Space != "xmlns" && a.Name.Local != "xmlns" {
			fmt.Fprintf(&b, " %s=%q", a.Name.Local, Redacted)
		}
	}
	if strings.HasSuffix(raw, "/>") {
		return b.String() + "/>"
	}
	return b.String() + ">"
}

// CheckSubtreeFilter refuses a NETCONF subtree filter that is not one or more
// balanced, well-formed elements. scrapligo pastes the filter into the RPC
// unescaped, so anything else could close <filter> and add an operation.
func CheckSubtreeFilter(f string) error {
	const max = 8 << 10
	if len(f) > max {
		return fmt.Errorf("filter is over %d bytes", max)
	}
	dec := xml.NewDecoder(strings.NewReader(f))
	dec.Strict = true
	depth, elems := 0, 0
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("filter is not well-formed XML: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth, elems = depth+1, elems+1
		case xml.EndElement:
			if depth--; depth < 0 {
				return errors.New("filter closes an element it did not open")
			}
		case xml.CharData:
		default:
			return fmt.Errorf("filter may hold only elements and text, not %T", t)
		}
	}
	if depth != 0 || elems == 0 {
		return errors.New("filter must be one or more complete elements")
	}
	return nil
}
