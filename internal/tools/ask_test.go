package tools

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/lcleveland/network-mcp/internal/change"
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

// A batch key drops the target but keeps the change: the same lines on
// another device match, other lines, another reason or another session do not.
func TestBatchKey(t *testing.T) {
	d := Deps{Changes: change.NewStore()}
	add := func(dev, sess string, lines ...string) string {
		p, err := d.Changes.Add(change.Plan{Device: dev, Session: sess, Lines: lines}, func(change.Plan) error { return nil })
		if err != nil {
			t.Fatal(err)
		}
		return p.ID
	}
	key := func(sid, id, reason string) (string, bool) {
		in := ChangeInput{Action: "apply", PlanID: id, Reason: reason}
		b, _ := json.Marshal(map[string]any{"action": "apply", "plan_id": id, "reason": reason})
		return d.batchKey(callReq(string(b), ""), sid, in)
	}
	a, _ := key("s", add("sw1", "s", "vlan 10"), "r")
	b, _ := key("s", add("sw2", "s", "vlan 10"), "r")
	if a != b {
		t.Error("same change on another device: keys differ")
	}
	for name, k := range map[string]func() (string, bool){
		"other lines":   func() (string, bool) { return key("s", add("sw2", "s", "vlan 20"), "r") },
		"other reason":  func() (string, bool) { return key("s", add("sw2", "s", "vlan 10"), "x") },
		"other session": func() (string, bool) { return key("t", add("sw2", "t", "vlan 10"), "r") },
	} {
		if got, _ := k(); got == a {
			t.Errorf("%s: same key", name)
		}
	}
	if _, ok := key("s", "missing", "r"); ok {
		t.Error("no plan: batch key issued")
	}
	now := time.Now()
	grantBatch(a, now)
	if !batched(b, now) || batched(b, now.Add(askTTL+time.Second)) {
		t.Error("grant not honoured for 10 minutes only")
	}
	save := func(dev string) string {
		k, _ := d.batchKey(callReq(`{"action":"save","device":"`+dev+`","reason":"r"}`, ""), "s", ChangeInput{Action: "save", Device: dev, Reason: "r"})
		return k
	}
	if save("sw1") != save("sw2") {
		t.Error("save on another device: keys differ")
	}
}
