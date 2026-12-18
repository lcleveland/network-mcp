package output

import (
	"strings"
	"testing"
)

func TestRedactXML(t *testing.T) {
	in := `<?xml version="1.0" encoding="UTF-8"?>
<rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="101"><data>
<native xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-native">
 <hostname>sw1</hostname>
 <username><name>admin</name><secret><encryption>9</encryption><secret>$9$abc</secret></secret></username>
 <snmp-server><community-config><name>s3cr3t-ro</name><permission>ro</permission></community-config></snmp-server>
 <key><chain><name>k1</name><key-string><!-- plain -->hunter2</key-string></chain></key>
 <router><ospf><passive-interface><interface>Gi0/1</interface></passive-interface></ospf></router>
 <user name="x" password="leak"/>
 <cdata><password><![CDATA[cdata-pw]]></password></cdata>
</native></data></rpc-reply>`
	out, n, err := RedactXML(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"$9$abc", "s3cr3t-ro", "hunter2", "leak", "cdata-pw", "plain", ">9<"} {
		if strings.Contains(out, leak) {
			t.Errorf("%q survived:\n%s", leak, out)
		}
	}
	for _, keep := range []string{"<hostname>sw1</hostname>", "<name>admin</name>", "<interface>Gi0/1</interface>", `message-id="101"`, `<?xml version="1.0"`} {
		if !strings.Contains(out, keep) {
			t.Errorf("%q lost:\n%s", keep, out)
		}
	}
	if n < 7 {
		t.Errorf("redactions %d", n)
	}
	for _, bad := range []string{"<a><b></a></b>", "<a>", "<a>&undefined;</a>", "not xml <"} {
		if _, _, err := RedactXML(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestCheckSubtreeFilter(t *testing.T) {
	for _, ok := range []string{
		`<interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces"/>`,
		`<native xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-native"><interface/></native><x/>`,
	} {
		if err := CheckSubtreeFilter(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"",
		"text only",
		`<x></filter></get><edit-config><target><running/></target><config/></edit-config><get><filter><x>`,
		`<x></filter><y></x>`, // balanced count, mismatched names
		`</filter><kill-session><session-id>1</session-id></kill-session><filter>`,
		`<a>`,
		`<?pi x?><a/>`,
		`<!DOCTYPE a><a/>`,
		`<a/><!-- c -->`,
		"<a>" + strings.Repeat("x", 9<<10) + "</a>",
	} {
		if err := CheckSubtreeFilter(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
