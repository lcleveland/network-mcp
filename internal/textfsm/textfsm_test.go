package textfsm

import (
	"os"
	"testing"
)

const ntc, napalm = "../../testdata/third_party/ntc-templates/", "../../testdata/third_party/napalm/"

func TestParseFixtures(t *testing.T) {
	for cmd, f := range map[string]string{
		"show version":               ntc + "cisco_ios_show_version.raw",
		"show inventory":             ntc + "cisco_ios_show_inventory.raw",
		"show interfaces":            ntc + "cisco_ios_show_interfaces2.raw",
		"show ip interface":          ntc + "cisco_ios_show_ip_interface3.raw",
		"show vlan brief":            napalm + "ios_show_vlan_brief.txt",
		"show lldp neighbors detail": ntc + "cisco_ios_show_lldp_neighbors_detail1.raw",
		"show cdp neighbors detail":  ntc + "cisco_ios_show_cdp_neighbors_detail2.raw",
		"show ip arp":                ntc + "cisco_ios_show_ip_arp.raw",
		"show mac address-table":     ntc + "cisco_ios_show_mac-address-table.raw",
		"show ip route":              ntc + "cisco_ios_show_ip_route1.raw",
		"show ip bgp summary":        ntc + "cisco_ios_show_ip_bgp_summary.raw",
	} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		recs, ok := Parse(cmd, string(b))
		if !ok {
			t.Errorf("%s: no records from %s", cmd, f)
			continue
		}
		t.Logf("%s: %d records, first %v", cmd, len(recs), recs[0])
	}
	if len(Templates) != 11 {
		t.Errorf("a template without a fixture: %d", len(Templates))
	}
}

func TestParseFallback(t *testing.T) {
	if _, ok := Parse("show clock", "12:00:00.000 UTC Mon Jan 1 2026"); ok {
		t.Error("parsed a command with no template")
	}
	if _, ok := Parse("show ip arp", "% Invalid input detected at '^' marker."); ok {
		t.Error("an error message parsed as records")
	}
}
