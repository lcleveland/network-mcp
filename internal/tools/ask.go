package tools

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// askTTL is how long a request state, and so an approval, stays valid.
const askTTL = 10 * time.Minute

// askKey signs request states; it lives as long as the process, so a restart
// only means asking again.
var askKey = func() []byte {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic(err)
	}
	return k
}()

// spent holds the nonces of answered states until they expire, so one answer
// approves one call.
var spent = struct {
	sync.Mutex
	m map[string]time.Time
}{m: map[string]time.Time{}}

// callDigest is the tool name plus the arguments re-encoded with sorted keys,
// so the same call hashes the same however the client ordered its JSON.
func callDigest(req *mcp.CallToolRequest) (string, error) {
	var args any
	if len(req.Params.Arguments) > 0 {
		if err := json.Unmarshal(req.Params.Arguments, &args); err != nil {
			return "", err
		}
	}
	b, err := json.Marshal(args)
	if err != nil {
		return "", err
	}
	return req.Params.Name + "\x00" + string(b), nil
}

func sign(nonce, at, digest string) string {
	m := hmac.New(sha256.New, askKey)
	m.Write([]byte(nonce + "\x00" + at + "\x00" + digest))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// newState is nonce.unixtime.HMAC for this exact call. The SDK keeps nothing
// between input-required rounds, so the state carries the binding.
func newState(req *mcp.CallToolRequest, now time.Time) (string, error) {
	digest, err := callDigest(req)
	if err != nil {
		return "", err
	}
	n := make([]byte, 16)
	if _, err := rand.Read(n); err != nil {
		return "", err
	}
	nonce, at := base64.RawURLEncoding.EncodeToString(n), strconv.FormatInt(now.Unix(), 10)
	return nonce + "." + at + "." + sign(nonce, at, digest), nil
}

var errUnbound = errors.New("the approval does not match this call (changed arguments, replayed, expired or missing); call again to be asked")

// verifyState checks the echoed state belongs to this exact call, is fresh
// and unused, and spends it.
func verifyState(req *mcp.CallToolRequest, now time.Time) error {
	parts := strings.Split(req.Params.RequestState, ".")
	if len(parts) != 3 {
		return errUnbound
	}
	digest, err := callDigest(req)
	if err != nil || !hmac.Equal([]byte(parts[2]), []byte(sign(parts[0], parts[1], digest))) {
		return errUnbound
	}
	at, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || now.Sub(time.Unix(at, 0)) > askTTL {
		return errUnbound
	}
	spent.Lock()
	defer spent.Unlock()
	for k, exp := range spent.m {
		if now.After(exp) {
			delete(spent.m, k)
		}
	}
	if _, used := spent.m[parts[0]]; used {
		return errUnbound
	}
	spent.m[parts[0]] = time.Unix(at, 0).Add(askTTL)
	return nil
}

// batches holds batch approvals (key -> expiry): when the person ticks
// "batch", the same call on other devices goes ahead without asking.
var batches = struct {
	sync.Mutex
	m map[string]time.Time
}{m: map[string]time.Time{}}

func grantBatch(key string, now time.Time) {
	batches.Lock()
	batches.m[key] = now.Add(askTTL)
	batches.Unlock()
}

func batched(key string, now time.Time) bool {
	batches.Lock()
	defer batches.Unlock()
	return now.Before(batches.m[key])
}
