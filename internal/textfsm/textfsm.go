// Package textfsm parses IOS-XE and classic IOS show output into records
// with ntc-templates' TextFSM templates (Apache-2.0, embedded unchanged
// from templates/; see templates/NOTICE and SOURCE). Only the commands the
// iosxe and ios getter profiles run have a template.
package textfsm

import (
	"embed"
	"strings"

	"github.com/sirikothe/gotextfsm"
)

//go:embed templates/*.textfsm
var templates embed.FS

// Templates maps a command, exactly as a getter sends it, to its template.
var Templates = map[string]string{
	"show version":               "cisco_ios_show_version.textfsm",
	"show inventory":             "cisco_ios_show_inventory.textfsm",
	"show interfaces":            "cisco_ios_show_interfaces.textfsm",
	"show ip interface":          "cisco_ios_show_ip_interface.textfsm",
	"show vlan brief":            "cisco_ios_show_vlan.textfsm",
	"show lldp neighbors detail": "cisco_ios_show_lldp_neighbors_detail.textfsm",
	"show cdp neighbors detail":  "cisco_ios_show_cdp_neighbors_detail.textfsm",
	"show ip arp":                "cisco_ios_show_ip_arp.textfsm",
	"show mac address-table":     "cisco_ios_show_mac-address-table.textfsm",
	"show ip route":              "cisco_ios_show_ip_route.textfsm",
	"show ip bgp summary":        "cisco_ios_show_ip_bgp_summary.textfsm",
}

// Parse returns the records cmd's template finds in out, keys in lower case
// as ntc-templates' own parser gives them, values a string or a list of
// strings. ok is false when cmd has no template, the template fails, or it
// finds no record, so the caller keeps the raw text.
//
// scrapligo's util.TextFsmParse wraps the same gotextfsm calls but reads the
// template from a file path or URL; these templates are embedded.
func Parse(cmd, out string) (recs []any, ok bool) {
	name, ok := Templates[cmd]
	if !ok {
		return nil, false
	}
	t, err := templates.ReadFile("templates/" + name)
	if err != nil {
		return nil, false
	}
	fsm := gotextfsm.TextFSM{}
	if err := fsm.ParseString(string(t)); err != nil {
		return nil, false
	}
	p := gotextfsm.ParserOutput{}
	if err := p.ParseTextString(out, fsm, true); err != nil || len(p.Dict) == 0 {
		return nil, false
	}
	for _, d := range p.Dict {
		r := make(map[string]any, len(d))
		for k, v := range d {
			if l, isList := v.([]string); isList {
				a := make([]any, len(l)) // []any, so output.RedactJSON reaches each item
				for i, s := range l {
					a[i] = s
				}
				v = a
			}
			r[strings.ToLower(k)] = v
		}
		recs = append(recs, r)
	}
	return recs, true
}
