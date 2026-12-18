package tools

import (
	"cmp"
	"context"
	"fmt"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/lcleveland/network-mcp/internal/creds"
	"github.com/lcleveland/network-mcp/internal/output"
	"github.com/lcleveland/network-mcp/internal/sshcli"
)

type NetconfInput struct {
	Action string `json:"action" jsonschema:"get_config: a datastore's configuration; get: configuration and operational state"`
	Device string `json:"device" jsonschema:"device name from the inventory"`
	Source string `json:"source,omitempty" jsonschema:"get_config: running (default), startup or candidate"`
	Filter string `json:"filter,omitempty" jsonschema:"subtree filter: one or more XML elements with their namespace, e.g. <interfaces xmlns=\"urn:ietf:params:xml:ns:yang:ietf-interfaces\"/>; at most 8 KiB"`
}

type NetconfOutput struct {
	Device      string             `json:"device"`
	Action      string             `json:"action"`
	Source      string             `json:"source,omitempty"`
	Port        int                `json:"port"`
	Output      string             `json:"output,omitempty"`
	DeviceError string             `json:"device_error,omitempty"`
	Untrusted   []string           `json:"_untrusted"`
	Redactions  int                `json:"_redactions"`
	Truncation  *output.Truncation `json:"_truncation,omitempty"`
}

func registerNetconf(s *mcp.Server, d Deps) {
	in, err := jsonschema.For[NetconfInput](nil)
	if err != nil {
		panic(err)
	}
	in.Properties["action"].Enum = []any{"get_config", "get"}
	in.Properties["source"].Enum = []any{"running", "startup", "candidate"}
	mcp.AddTool(s, &mcp.Tool{
		Name:  "network_netconf",
		Title: "Read structured config or state over NETCONF",
		Description: "Read one device over NETCONF (RFC 6241 over SSH) with its read credential: get_config returns a datastore's " +
			"configuration, get returns configuration plus operational state, both as the device's XML <rpc-reply>. Narrow " +
			"with a subtree filter; get without one can be very large. Read-only: no other RPC is ever sent.\n\n" +
			"The device must have NETCONF enabled (IOS-XE: netconf-yang; NX-OS: feature netconf) on port 830, or the " +
			"platform's netconf_port, and that port's host key must be pinned in known_hosts as [address]:port; the SSH " +
			"pin does not cover it. network_status checks only SSH.\n\n" +
			"Text inside elements named like password, secret, key, community, psk, hash, token, credential, cipher or auth " +
			"(or below one) is replaced with <redacted>, so some non-secret fields are hidden too; _redactions counts them. " +
			"A reply that is not well-formed XML is refused. Output over 60 KiB is cut; _truncation says so.\n\n" + UntrustedNote,
		InputSchema: in,
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: new(true)},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in NetconfInput) (*mcp.CallToolResult, NetconfOutput, error) {
		switch {
		case in.Action != "get_config" && in.Action != "get":
			return nil, NetconfOutput{}, fmt.Errorf("action must be get_config or get, not %q", in.Action)
		case in.Action == "get" && in.Source != "":
			return nil, NetconfOutput{}, fmt.Errorf("source is only for get_config")
		case in.Action == "get_config":
			in.Source = cmp.Or(in.Source, "running")
			if in.Source != "running" && in.Source != "startup" && in.Source != "candidate" {
				return nil, NetconfOutput{}, fmt.Errorf("source must be running, startup or candidate, not %q", in.Source)
			}
		}
		if in.Filter != "" {
			if err := output.CheckSubtreeFilter(in.Filter); err != nil {
				d.deny("read_gate", in.Device, "", "netconf filter", err)
				return nil, NetconfOutput{}, err
			}
		}
		g, err := d.sshGate(ctx, in.Device)
		if err != nil {
			return nil, NetconfOutput{}, err
		}
		port := cmp.Or(g.plat.NetconfPort, sshcli.NetconfPort)
		out := NetconfOutput{Device: g.dev.Name, Action: in.Action, Source: in.Source, Port: port, Untrusted: []string{"output"}}
		c, err := creds.Read(d.Config.CredentialsDir, g.ref)
		if err != nil {
			return nil, out, err
		}
		raw, err := sshcli.NetconfRead(sshcli.Target{
			Addr: g.addr, Port: port, KnownHosts: d.Config.KnownHosts, Cred: c, Timeout: d.Config.RequestTimeout,
		}, in.Action, in.Source, in.Filter)
		if err == nil {
			raw, out.Redactions, err = output.RedactXML(raw)
		}
		if err != nil {
			out.DeviceError, out.Redactions, out.Untrusted = deviceError(err)
			return nil, out, nil
		}
		f, _ := output.NewFilter(nil, nil, "")
		var n int
		out.Output, n, out.Truncation = f.Text(raw, false)
		out.Redactions += n
		return nil, out, nil
	})
}
