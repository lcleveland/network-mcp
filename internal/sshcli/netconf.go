package sshcli

import (
	"fmt"

	"github.com/scrapli/scrapligo/driver/netconf"
	"github.com/scrapli/scrapligo/driver/opoptions"
	"github.com/scrapli/scrapligo/response"
	"github.com/scrapli/scrapligo/util"
)

// NetconfPort is the IANA NETCONF-over-SSH port, used when a platform sets none.
const NetconfPort = 830

// NetconfRead opens a NETCONF session with Open's transport, pinned
// known_hosts and credential, runs one read RPC and closes. op is
// "get_config" (source running, startup or candidate) or "get"; filter is a
// subtree filter the caller has already checked, or "". It returns the
// <rpc-reply> as sent; an <rpc-error> reply is an error.
func NetconfRead(t Target, op, source, filter string) (string, error) {
	d, err := netconf.NewDriver(dialHost(t), transportOpts(t)...)
	if err != nil {
		return "", &OpenError{Stage: StageConnect, Err: err}
	}
	if err := d.Open(); err != nil {
		return "", openError(err)
	}
	defer d.Close()
	var ropts []util.Option
	if filter != "" {
		ropts = append(ropts, opoptions.WithFilter(filter), opoptions.WithFilterType(netconf.FilterSubtree))
	}
	var r *response.NetconfResponse
	switch op {
	case "get_config":
		r, err = d.GetConfig(source, ropts...)
	case "get":
		r, err = d.Get(filter, ropts...)
	default:
		return "", fmt.Errorf("unknown NETCONF read %q", op)
	}
	switch {
	case err != nil:
		return "", err
	case r.Failed != nil:
		return "", fmt.Errorf("%w: %s", r.Failed, r.Result)
	case len(r.Result) > MaxRead:
		return "", ErrDeviceLimit
	}
	return r.Result, nil
}
