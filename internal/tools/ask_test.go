package tools

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func callReq(args string, state string) *mcp.CallToolRequest {
	return &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: "network_change", Arguments: json.RawMessage(args), RequestState: state}}
}

// An approval binds to the exact call: same arguments in any key order pass
// once; changed arguments, a replay, a missing, forged or expired state fail.
func TestApprovalBinding(t *testing.T) {
	now := time.Now()
	args := `{"action":"apply","plan_id":"p1","reason":"r"}`
	state, err := newState(callReq(args, ""), now)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyState(callReq(`{"action":"apply","plan_id":"p2","reason":"r"}`, state), now); err == nil {
		t.Error("changed arguments accepted")
	}
	if err := verifyState(callReq(args, ""), now); err == nil {
		t.Error("missing state accepted")
	}
	if err := verifyState(callReq(args, "a.1.forged"), now); err == nil {
		t.Error("forged state accepted")
	}
	if err := verifyState(callReq(args, state), now.Add(askTTL+time.Second)); err == nil {
		t.Error("expired state accepted")
	}
	if err := verifyState(callReq(`{"reason":"r","plan_id":"p1","action":"apply"}`, state), now); err != nil {
		t.Errorf("matching retry refused: %v", err)
	}
	if err := verifyState(callReq(args, state), now); err == nil {
		t.Error("replay accepted")
	}
}
