package tools

import (
	"strings"
	"testing"

	"github.com/lcleveland/network-mcp/internal/sshfake"
)

// Bad arguments and injected filters are refused before any dial; a device
// without NETCONF comes back as device_error.
func TestNetconfRefusals(t *testing.T) {
	e := start(t, nil, sshfake.Options{})
	for _, tc := range []struct {
		args map[string]any
		want string
	}{
		{map[string]any{"action": "edit_config", "device": "dev1"}, "edit_config does not equal"},
		{map[string]any{"action": "get", "device": "dev1", "source": "running"}, "only for get_config"},
		{map[string]any{"action": "get_config", "device": "dev1", "source": "flash"}, "flash does not equal"},
		{map[string]any{"action": "get", "device": "dev1", "filter": `<x></filter></get><kill-session><session-id>1</session-id></kill-session><get><filter><x>`}, "filter"},
		{map[string]any{"action": "get", "device": "dev1", "filter": `<x></filter><y></x>`}, "filter is not well-formed"},
	} {
		if _, errText := e.call(t, "network_netconf", tc.args); !strings.Contains(errText, tc.want) {
			t.Errorf("%v: %q", tc.args, errText)
		}
	}
	if !strings.Contains(e.audit.String(), "netconf filter") {
		t.Errorf("filter refusal not audited: %s", e.audit)
	}
	out, errText := e.call(t, "network_netconf", map[string]any{"action": "get_config", "device": "dev1"})
	if errText != "" || out["device_error"] == nil || out["port"] != float64(830) || out["source"] != "running" {
		t.Errorf("unreachable: %v %s", out, errText)
	}
}
