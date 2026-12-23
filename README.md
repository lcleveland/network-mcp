# network-mcp

An MCP server, written in Go, that reads network devices over SSH and SNMP. It is general-purpose: any SSH device works through the generic driver, IOS-XE and NX-OS have first-class drivers, and any SNMP v2c or v3 agent can be read. It can export configs and, when enabled, apply gated config changes to IOS-XE. It serves stdio or streamable HTTP and is packaged as a Nix flake with a NixOS module.

The server is read-only unless `--allow-config` enables config changes (below). Before anything reaches a device, it checks four things:
- the device is in the inventory and opted in;
- every address the device resolves to is inside `management_prefixes`;
- the device's SSH host key matches the `--known-hosts` file (no trust-on-first-use);
- free-form commands pass the read gate.

## Tools

| Group | Tool | What it does |
|---|---|---|
| core (always on) | `network_status` | Without `device`: version, enabled groups, inventory source health. With `device`: each connect check in order (prefix gate, TCP, host key, auth, prompt), then an SNMP `sysUpTime.0` read if the device has SNMP. Runs no CLI command, with one exception: on NX-OS, after the prompt, `show checkpoint summary` (read credential, writes on or off) lists any stale `network-mcp-*` checkpoint in `stale_checkpoints`, reported as its own check. |
| core (always on) | `network_inventory` | `list` (filters `name` glob, `platform`, `driver`, `tag`; `fields`; `limit` 50, max 200) or `get` (`name`: merged record, provenance, credential ref names, and gate verdicts `opt_in`, `in_prefix`, `host_key_pinned`, `reachable_reason`). Contacts no device. |
| cli | `network_show` | `device` and exactly one of `getter` or `command`; filters `include`, `exclude`, `section`. Raw text, or JSON in `data` on NX-OS. |
| cli | `network_config` | `action: get`, `device`, `source: running\|startup`; the same filters. Always redacted. |
| netconf | `network_netconf` | `get_config` (`device`, `source` running/startup/candidate, default running) or `get` (config and state), optional subtree `filter` (well-formed elements only, ≤8 KiB). Returns the `<rpc-reply>` XML. Needs NETCONF on the device (port 830 or the platform's `netconf_port`) and that port's host key pinned as `[address]:port`. Text under elements named like password/secret/key/community/psk/hash/token/credential/cipher/auth is `<redacted>`; a malformed reply is refused. |
| snmp | `network_snmp` | `get` (`device`, up to 16 `oids`), `walk` / `bulkwalk` (`device`, root `oid`, `after`, `max_rows` 500/max 5000), `resolve` (`oids`, name ↔ OID offline). Rows `{oid, name, type, value}`. |
| export | `network_export` | `devices` (at most 50), `kinds: [running, startup]`, `destination`, `reason`. Writes `<device>/<kind>.txt` to a configured destination; returns per device and kind `ref`, `changed`, `sha256` or an error, never config text. Absent without `destinations`. |
| change | `network_change` | Only with `--allow-config`. `plan`: `device`, `lines` (≤200), `reason`; returns `plan_id`, the lines as a `+` diff, `pre_hash`, `expires`. `apply`: `plan_id`, `revert_minutes` (2–15, default 5), `reason`; returns `change_id`, `deadline`, `post_hash`, the device diff and, on NX-OS, `warning`. `confirm` / `rollback`: `change_id`, `reason`. `save`: `device`, `reason`, only with `--allow-save`. `status`: this session's plans and pending changes, and the counts; with an NX-OS `change_id`, the other `network-mcp-*` checkpoints on its device (`stale_checkpoints`). After a restart there are no change records: list leftover checkpoints with `network_status` and `device`. |

**Export.** On demand only; history lives in the destination. Configs are redacted before any sink unless the destination sets `redact: false`, which is logged on every export. A device is written whole or not at all, an identical config is not rewritten (`changed: false`), and every export is audit-logged (destination, devices, kinds, hashes, refs, `redact`, reason, session) before anything is written; if the audit line cannot be written the export is refused. Device names with `/`, `\`, `..`, control characters or a leading `.`, and IP literals, are refused. The `dir` sink writes a temp file, fsyncs and renames, confined to its root. The `git` sink (go-git, no `git` binary) commits a batch only when the tree changed, author `network-mcp`, message the reason and MCP session; `ref` is the commit. With a `remote` it pushes after every export, also when nothing changed; a failed push keeps the commit and reports the error. An ssh:// remote's host key is pinned by `known_hosts`, never trusted on first use, and `~/.ssh` is never read. The `s3` sink stores the body's SHA-256 as object metadata and skips the put when it matches; `ref` is the key, plus `?versionId=` when the bucket versions. Its client is built from the credential ref alone: no environment variable, `~/.aws` file or instance metadata.

**Change plans.** A plan is for one IOS-XE or NX-OS device with a `write_ref` (classic IOS, generic SSH and ad-hoc devices are refused; the `read_ref` is never used). Lines are printable ASCII without `?` or `|`; `do`, `end`, `exit` and `configure` are refused. The server reads the unredacted running config with the write ref, hashes it (SHA-256 after dropping volatile lines, CR, ANSI, trailing spaces and blank lines; the text never leaves the server) and refuses the whole plan if any line matches the management-plane denylist: each typed token is compared as a prefix of the entry's token, so abbreviations match, after stripping a leading `no`/`default`. Compiled-in entries: `aaa`, `username`, `enable`, `line`, `ip ssh`, `crypto`, `snmp-server`, `boot`, `reload`, `erase`, `config-register`, `alias`, `event manager`, `kron`, `archive`, `parser`, `configuration mode`, `privilege`, `banner`, `macro`, `ip http`, `restconf`, `netconf-yang`, `ip scp`/`ftp`/`tftp`, `logging`, `license`, `key`, `tacacs`, `radius`, `radius-server`, `service internal`, `gnxi`, `checkpoint`, `rollback`, `feature`, `ssh`, `role`, `hostname`, `switchname`, `ip domain-name`, `copp`, `control-plane`, `policy-map type control-plane`, `class-map type control-plane`; `write_deny` adds more. From the running config it also denies the ACLs named by `access-class`, `snmp-server` or the connect interface's filters, the management VRF (`vrf context management`, `vrf definition Mgmt-*`, the connect interface's VRF) and its routes, and the interface that owns the address the server dials. It also denies the control-plane policy: the policy-maps named by `service-policy` under `control-plane` and their child policies, the class-maps they use (nested ones too, a class shared with another policy included) and the ACLs those class-maps match; if one of those names has no block in the config, every `policy-map` and `class-map` line is denied. The plan is kept in memory for 10 minutes, bound to the MCP session, the device address, its pinned host key, driver, lines, hash, write ref and reason, and is single-use; a restart voids it. Plans, denials, refusals and expiries are audit-logged; if the audit line cannot be written the plan is refused. The device's config is not touched.

**Approval.** When the MCP client supports elicitation, `apply`, `save` and `archive` first ask the person to approve, showing the device, the plan's lines (redacted as in the diff) and the reason. Anything but accept refuses (audit outcome `declined`) before the device is touched, and the plan stays usable. A client without elicitation keeps the old behaviour: the reason and the audit log are the only gate. The question is shown by the client, so this guards against a model acting unseen, not against a hostile client.

**Writes.** Off by default. This path is **unvalidated on hardware**: it was built against Cisco's documentation and a fake device, never a lab switch, so trial it on a non-critical device first. The steps below are IOS-XE's; NX-OS differs as described under **NX-OS**.
- **Before apply**, the operator must configure `archive` / `path` on the device; the server never does, and refuses without it. A platform with `revert: server` skips that (see **IOS-XE without archive** below). A platform with `archive_path: <filesystem:path>` (IOS-XE only, e.g. `flash:archive`) lets the server do it once instead: `network_change action=archive device=<name> reason=…` holds the device against an apply, checks the configuration is not locked, sends `configure terminal`, `archive`, `path <archive_path>`, `end`, and checks `archive path` is now in the running config (`archive_configured`; `already_configured` if it was there). That is a plain running-config change: audited, not reverted and not saved. Like a confirmed change, its post-hash is recorded, so a later `save` (with `--allow-save`) may write exactly that config to startup; `already_configured` records nothing. A plan made before it no longer matches the device. Without `archive_path` the server never configures archive, and plan lines still may not touch it.
- **apply** uses up the plan and takes the device's slot: a second apply on the device, or more than `--max-pending-changes` at once, is refused, not queued (reads are never blocked). On a fresh SSH session with the write ref, the prompt must be privileged (`#`; the server never runs `enable`), and the server refuses unless `archive path` is set, `show archive config rollback timer` shows nothing pending, `show configuration lock` is clear and the running config still hashes to `pre_hash`. It then sends `configure terminal revert timer <revert_minutes>`, each line, and `end`. Any reply line starting with `%` sends `configure revert now`. Otherwise it records `post_hash` and `show archive config differences` (redacted, in `_untrusted`) and keeps the session open until the deadline.
- **confirm** must come before the deadline from the same MCP session. It dials a **new** SSH session (proving the device is still reachable), checks the running config hashes to `post_hash`, sends `configure confirm` and checks no timer is left. If the new session's confirm is refused (IOS-XE may tie it to the session that started the timer), it is retried on the apply session. Any failure means no confirm, and the device timer reverts the change.
- **rollback** sends `configure revert now` and checks the running config hashes to `pre_hash`.
- **Deadline check.** One minute after the deadline, an unconfirmed change frees its slot and the server dials once more and audits `reverted`, `not_reverted` or `unreachable`. If the server dies first, the device timer still reverts.
- **save** (`--allow-save`) runs `copy running-config startup-config` only when nothing is pending on the device (in this process, or a revert timer from any) and the running config hashes to the `post_hash` of the last change this server confirmed there. Records do not survive a restart, so after one, save by hand. Confirm never saves.
- Every step needs a `reason`. Each audit line carries the change fields (`change_id`, `pre_hash`, `post_hash`, `revert_minutes`, `deadline`, redacted commands, truncated device error). A `started` line is written before anything reaches the device; if it cannot be written, the step is refused, and if apply's final line cannot be written, the change is reverted.
- Not lab-checked: the reply texts parsed (`No Rollback Confirmed Change pending`, `Owner PID`, `[OK]`), whether a new session may confirm, whether a timed revert leaves a stale lock, how long the revert takes, and whether config-mode prompts keep the whole hostname.
- **NX-OS** has no timed revert for a set of lines, so **the server reverts it**. apply refuses while any `network-mcp-*` checkpoint is on the device (`show checkpoint summary`), re-hashes, then sends `checkpoint network-mcp-<change_id>`, `configure terminal`, each line and `end`; any reply line starting with `%` or `ERROR` sends `rollback running-config checkpoint network-mcp-<change_id> atomic`. The diff is `show diff rollback-patch checkpoint network-mcp-<change_id> running-config`. confirm (same checks) sends `no checkpoint network-mcp-<change_id>`. rollback, and the server **at the deadline** (no grace) if unconfirmed, dial a fresh session, roll back to the checkpoint and delete it only once the running config hashes to `pre_hash`; the deadline line audits `reverted`, `not_reverted` or `unreachable`. save is also refused while any `network-mcp-*` checkpoint is on the device.
- **NX-OS accepted risk (user ruling, #10):** if the server stops before the deadline, or the change cuts it off from the device, **the change stays applied** until an operator runs `rollback running-config checkpoint network-mcp-<change_id>`; apply's `warning` says so. Change records do not survive a restart. Find leftovers by name: a `network-mcp-*` checkpoint is a change nobody confirmed or rolled back, and `network_status` with the device lists them. A failed deadline rollback is not retried; its checkpoint stays as the marker. There is no recover action: after a restart the server has no plan, `pre_hash` or reason for the checkpoint, so recovery is manual.
- **Recovering a leftover checkpoint** (unvalidated on hardware, #13):
  1. `network_status device=<name>` lists `stale_checkpoints`.
  2. Find the apply audit line by `change_id` (the suffix of the checkpoint name). It holds the reason, lines, `pre_hash` and `post_hash`.
  3. On the device, run `show diff rollback-patch checkpoint network-mcp-<id> running-config`.
  4. Decide whether to revert or keep. Before reverting, check for edits made after the checkpoint, because a rollback undoes them too.
  5. To revert: `rollback running-config checkpoint network-mcp-<id> atomic`, then `no checkpoint network-mcp-<id>`. To keep: `no checkpoint network-mcp-<id>`.
  6. A `network-mcp-*` checkpoint with no matching audit line was not created by this server; treat it as suspect.
- Not lab-checked on NX-OS: every reply text (`show checkpoint summary` layout, which the server scans for any `network-mcp-` name; `ERROR` prefixes; `Copy complete`), rollback atomicity and how long it takes (the deadline rollback must finish within one `--request-timeout`, else it audits `unreachable` and keeps the checkpoint), and checkpoint behaviour across version families.
- **IOS-XE without archive** (`platforms.<value>.revert: server`, user ruling; default `device`): for IOS-XE devices with no `archive path`, the server reverts like NX-OS. apply refuses while any `flash:network-mcp-*.cfg` is on flash (`dir flash:`) or the configuration is locked, re-hashes, then sends `copy running-config flash:network-mcp-<change_id>.cfg`, `configure terminal`, each line and `end`; any `%` reply sends `configure replace flash:network-mcp-<change_id>.cfg force`. The diff is `show archive config differences flash:network-mcp-<change_id>.cfg system:running-config` (a failure there only blanks the diff). confirm deletes the snapshot (`delete /force`); rollback, and the server at the deadline if unconfirmed, run `configure replace … force` and delete the snapshot only once the running config hashes to `pre_hash`. save is refused while any snapshot is on flash. **Same accepted risk as NX-OS:** if the server stops before the deadline, or the change cuts it off, the change stays applied; apply's `warning` gives the recovery commands. The plan records the revert mode, so changing the setting affects only new plans.
- **Recovering a leftover snapshot** (unvalidated on hardware, #13): `network_status device=<name>` lists it in `stale_checkpoints`; find the apply audit line by `change_id`; on the device compare with `show archive config differences flash:network-mcp-<id>.cfg system:running-config`; to revert run `configure replace flash:network-mcp-<id>.cfg force`, then (either way) `delete /force flash:network-mcp-<id>.cfg`. A snapshot with no matching audit line was not created by this server; treat it as suspect.
- Not lab-checked for IOS-XE without archive: the `copy` prompt and `bytes copied` reply, that `configure replace` and the file diff work without `archive` configured, the `dir flash:` layout, and that `flash:` names the right filesystem on every model (ISR `bootflash:` is aliased as `flash:` on the versions documented).

**Config reads.** `network_config` sends a command the server picks, never user text, so it skips the read gate's deny list (which blocks config dumps in `network_show`). IOS, IOS-XE and NX-OS use `show running-config` and `show startup-config`; any other platform needs `platforms.<value>.config.running` / `.startup`, which must stay inside the read gate's character set, and is refused until set. Redaction patterns are Cisco-shaped; elsewhere only the catch-all (`password`, `secret`, `key`, `community`, `psk`, `passphrase`) is likely to match, so give the server a read-only device account.

**SNMP.** Only v2c and v3 authPriv, with version and credentials from the device's `snmp` rule (`{version, ref, port?}`, port 161 by default), never from arguments. v1, noAuth and authNoPriv refuse startup; a device with no `snmp` rule is refused. The SNMP address passes the same prefix gate as SSH. The server never sends a SET and listens for no traps. Walks stop at the end of the subtree, `endOfMibView`, `max_rows` or about 60 KiB, and `_truncation.hint` then says `use after: <oid>`; an agent whose OIDs do not increase ends the walk with an error. The community and USM subtrees (`1.3.6.1.6.3.18`, `1.3.6.1.6.3.15`) are refused on request and withheld from answers. Printable octet strings come back as sanitized text, others as `0x` hex, missing objects as `null` with a warning. Names resolve offline through [gomib](https://github.com/golangsnmp/gomib) over net-snmp's IETF/IANA MIBs plus ENTITY-MIB (RFC 6933), P-BRIDGE-MIB and Q-BRIDGE-MIB (RFC 4363, VLANs and the 802.1Q forwarding table) and the modules they import, built in; the IEEE LLDP-MIB is not, until its licence is confirmed; `--mib-dir` adds vendor MIBs (files at the top level of each directory, ending in `.txt`, `.mib`, `.my`, `.mi2` or nothing; the module name comes from the file's content), and numeric OIDs always work. A module with a syntax error refuses startup; an unresolved import does not.

**Platforms.** The device's `platform` value picks the driver and getter profile, ignoring case:

| Platform values | Driver | Getters |
|---|---|---|
| `ios-xe`, `iosxe`, `cisco_iosxe`, `cisco-ios-xe` | `iosxe` | `iosxe` |
| `nx-os`, `nxos`, `cisco_nxos`, `cisco-nx-os` | `nxos` | `nxos` |
| `ios`, `cisco_ios`, `cisco-ios` | `generic_ssh` | `ios` |
| anything else or missing | `generic_ssh` | none |

The `iosxe` and `nxos` drivers use scrapligo's embedded platform definitions and send only the session-only `terminal width` and `terminal length 0` before the first command. They never run `enable`: an account that lands at `>` reads at exec level. Getters use NAPALM names (`facts`, `inventory`, `environment`, `interfaces`, `interfaces_ip`, `vlans`, `lldp_neighbors`, `cdp_neighbors`, `arp_table`, `mac_address_table`, `routes`, `bgp_neighbors`); each maps to one command that passes the read gate. On NX-OS the server appends ` | json` after the gate: valid JSON comes back in `data` with `parsed: true` (keys such as `community` or `password` are redacted), and anything else, or JSON over 60 KiB or with a filter, comes back as text with `parsed: false`. On IOS-XE and classic IOS (profiles `iosxe` and `ios`), the output of the getters' commands (`show version`, `show inventory`, `show interfaces`, `show ip interface`, `show vlan brief`, `show lldp neighbors detail`, `show cdp neighbors detail`, `show ip arp`, `show mac address-table`, `show ip route`, `show ip bgp summary`, whether asked for by getter or as `command`) is parsed with the matching [ntc-templates](https://github.com/networktocode/ntc-templates) TextFSM template, embedded in the binary: the records come back in `data` as a list with lower-case keys and `parsed: true`, redacted like NX-OS JSON. With a filter, when the template finds no record or fails, or when the records exceed 60 KiB, the raw text comes back with `parsed: false`. `environment` has no template and stays text.

Results are JSON built by the server. Device text appears only in the fields listed in `_untrusted`, and device-side failures appear in `device_error`.

**Read gate.** A command must:
- use only letters, digits, spaces and `. / : _ , -`, so pipes, `;`, `?`, quotes and newlines are refused;
- be at most 256 bytes;
- start with the full keyword `show`, `display`, `dir`, `ping` or `traceroute` (abbreviations are refused);
- avoid a compiled-in deny list (`debug`, `terminal`, `configure`, `show running`, `show tech`, …). Matching works on token prefixes, so `sh run` and `conf t` are caught too.

`ping` and `traceroute` take a target, at most 6 tokens, and no `repeat`, `count`, `size`, `timeout` or `sweep`. Every refusal is audit-logged.

## Configuration

| Flag | Env | Default |
|---|---|---|
| `--config` | `NETWORK_MCP_CONFIG` | required |
| `--credentials-dir` | `CREDENTIALS_DIRECTORY` | required |
| `--known-hosts` | `NETWORK_MCP_KNOWN_HOSTS` | required if any device uses SSH |
| `--tool-groups` | | all (`cli`, `netconf`, `snmp`, `export`, `change`; `core` is always on; `snmp` is dropped when no rule sets `snmp`) |
| `--mib-dir` (repeatable) | | none; extra MIB modules, a parse error refuses startup |
| `--allow-adhoc` | | off; needs `adhoc_prefixes` |
| `--allow-config` | | off; registers `network_change` and refuses startup unless every rule's `write_ref` file exists with no group or world access (group read is allowed in `$CREDENTIALS_DIRECTORY`, where systemd makes every file 0440) |
| `--max-pending-changes` | | 1; applied but unconfirmed changes at once, across devices |
| `--allow-save` | | off; adds `network_change` `save`; needs `--allow-config` |
| `--request-timeout`, `--log-level` | `NETWORK_MCP_LOG_LEVEL` | `30s`, `info` |
| `--stdio` / `--http` | | stdio |
| `--addr`, `--path` | | `127.0.0.1:8232`, `/mcp` |
| `--http-auth-token-file` | `NETWORK_MCP_HTTP_AUTH_TOKEN_FILE` | the credential `http-auth-token` if present; a non-loopback listener requires a token |

**HTTP.** Clients send `Authorization: Bearer <token>`, compared in constant time. The server refuses to start on a non-loopback `--addr` without a token, and never logs it. `/healthz` stays open.

The config file holds structure only, never secrets:

```yaml
management_prefixes: [192.0.2.0/24]   # empty or missing refuses startup, unless NetBox supplies them
adhoc_prefixes: [192.0.2.128/25]      # optional, inside management_prefixes; used only with --allow-adhoc
# prefixes_ref: net-prefixes           # instead of both lists above (never with them); see Credential refs
resolve_names: false                   # true: DNS-resolve a device no source gives an address
sources:                               # merged in this order; see Inventory
  - {name: file, type: file, path: /etc/network-mcp/devices.yaml}
  - name: netbox
    type: netbox                       # read-only
    url: https://netbox.example.com
    token_ref: netbox-token            # credential ref holding {"token": …}
    opt_in_tag: network-mcp            # only devices with this tag are opted in
    address_order: [primary_ip4, primary_ip6, oob_ip]  # the default
    filters: {site: dc1}               # optional extra /api/dcim/devices/ filters
    management_prefixes: {tag: network-mcp-mgmt}  # optional, or {role: management}; see Management prefixes from NetBox
rules:                                 # credentials and SNMP; never from a source
  - {match: default,          read_ref: ssh-read}
  - {match: {platform: nxos}, read_ref: nxos-read, write_ref: nxos-write}
  - {match: {tag: core},      snmp: {version: v3, ref: snmp-core}}
  - {match: {device: dev1},   read_ref: dev1-read}
  - {match: adhoc,            read_ref: adhoc-read}
platforms:                             # optional; keys match the platform value, ignoring case
  c9k: {driver: iosxe, profile: iosxe} # nothing is inferred: set both
  cisco-ios-xe: {revert: server}       # IOS-XE without archive path: server-driven revert (see Writes)
  # cisco-ios-xe: {archive_path: flash:archive}  # or: let network_change action=archive configure it (see Writes)
  # cisco-nxos: {netconf_port: 830}  # network_netconf port (default 830); pin [address]:port in known_hosts
  aos:
    getters: {clients: show clients}   # name -> command; overrides a profile getter of the same name
    read_allow: [who]                  # extra first keywords
    read_deny: [show clients detail]   # extra deny entries
    config: {running: show running-config, startup: show startup-config} # for network_config
destinations:                          # optional; none means no network_export
  local: {type: dir, path: /var/lib/network-mcp/export}  # redact: false is allowed, off by default
  repo:                                # one commit per export; remote optional (ssh:// or https://)
    {type: git, path: /var/lib/network-mcp/repo, branch: main, remote: 'ssh://git@git.example.com/configs.git',
     credential: git-push, known_hosts: /etc/network-mcp/git_known_hosts}  # known_hosts required for ssh://
  bucket:                              # endpoint for non-AWS stores; checksum when_required|when_supported
    {type: s3, endpoint: 'https://s3.example.com', region: us-east-1, bucket: configs, prefix: net/, path_style: true, credential: s3-export}
write_deny: [spanning-tree]            # optional; adds to the network_change denylist, never removes
```

Getter commands pass the same read gate. Allow and deny entries only add: none removes a compiled-in deny or widens the character set, and an unknown driver or profile, or a getter command the gate refuses, stops startup.

The device file is a list. Names are unique and case-insensitive, and every device listed is opted in. Only `name` is required, so the file can patch a field NetBox lacks:

```yaml
- {name: dev1, address: 192.0.2.10}
- {name: dev2, address: dev2.example.net, port: 2222, platform: cisco_ios, tags: [core]}
```

**Inventory.** Sources merge by device name, field by field: the first source in `sources` that sets a field wins, and `provenance` records which one. A device in one source only is kept. Each source's list is cached for 60 s; a failed source contributes nothing (no stale data) and `network_status` shows its error. NetBox is queried with `?tag=<opt_in_tag>`, and the tag is checked again on every object because NetBox ignores filters it does not know. A device with no address (and `resolve_names` off) or with neither a `read_ref` nor an `snmp` rule is refused with the reason. A device with only an `snmp` rule is SNMP-only: `network_snmp` reads it, the SSH tools refuse it and `network_status` skips the SSH checks. A platform the table does not know gets `generic_ssh`.

**Management prefixes from NetBox.** One `netbox` source may set `management_prefixes: {tag: …}` or `{role: …}` (exactly one). At startup the server reads every IPAM prefix carrying that tag or role slug (checked again on each object, as for devices) and uses them instead of the file's `management_prefixes` or `prefixes_ref` list; it never re-reads them, so a NetBox edit takes effect only after a restart. The file list, when set, is then only a fallback: if NetBox cannot be reached (connection error, timeout, 5xx) the server starts on the file list and logs a warning, and without a file list it refuses to start. A NetBox that answers wrongly never falls back: a rejected token, no matching prefix or a malformed prefix refuses startup. `adhoc_prefixes` stay in the file or `prefixes_ref` and must sit inside whichever list is used. The startup log gives only the source and a count. In this mode **NetBox write access decides where the server may connect**: anyone who can tag a prefix or set a device's address can widen it, and the pinned host key is then the only independent check.

**Rules.** `read_ref`, `write_ref` and `snmp` resolve separately, default < platform (the platform value or its driver) < tag < device; among rules of one level the first listed wins. `write_ref` never falls back to `read_ref`.

**Ad-hoc addresses.** With `--allow-adhoc`, a `device` that is an IP literal no source knows is accepted if it is inside `adhoc_prefixes`: `generic_ssh`, credentials from the `adhoc` rule only, host key still pinned. Without the flag it is refused.

**Credential refs.** A ref is the file `$CREDENTIALS_DIRECTORY/<ref>`. It holds JSON, either `{"username": …, "password": …}` or `{"username": …, "private_key": …}`; an SNMP ref holds `{"community": …}` for v2c or `{"username", "auth_protocol", "auth_password", "priv_protocol", "priv_password"}` for v3 (auth `MD5`, `SHA`, `SHA224`–`SHA512`; priv `DES`, `AES`, `AES192`, `AES256`, `AES192C`, `AES256C`). An export `credential` holds `{"username"?, "private_key"}` for a git ssh:// remote, `{"username"?, "token"}` for https:// (username defaults to `git`), or `{"access_key_id", "secret_access_key", "session_token"?}` for s3. The server reads it on every connect and never caches or logs it. The `prefixes_ref` ref holds `{"management_prefixes": ["192.0.2.0/24"], "adhoc_prefixes": ["192.0.2.128/25"]}` (`adhoc_prefixes` optional), read once at startup; the same checks apply, and its errors and the startup log name no prefix (the log shows only counts). No secret is ever taken from a flag or an environment variable.

**Host keys.** The server dials the resolved IP address, so pin each device's key in the `--known-hosts` file under its IP (`[ip]:port` for a port other than 22). `network-mcp hostkey ADDR[:PORT]` prints the key a device presents, using the server's own SSH algorithms (so it works where `ssh-keyscan` refuses an old `diffie-hellman-group14-sha1` device): its SHA256 fingerprint, for RSA the hex IOS shows under `show crypto key mypubkey rsa`, and the `known_hosts` line. It stops before authenticating and writes no file; check the key on the device before appending the line. When `network_status` fails at `host_key`, `offered_host_key` gives the same fingerprint, taken from the refused handshake itself (scrapligo's `HostKeyError`), so no second connection is made.

**Audit.** One JSON line per event goes to stderr, which lands in journald under systemd.

## Nix

```nix
{
  inputs.network-mcp.url = "github:lcleveland/network-mcp";

  outputs = { nixpkgs, network-mcp, ... }: {
    nixosConfigurations.host = nixpkgs.lib.nixosSystem {
      modules = [
        network-mcp.nixosModules.default
        {
          services.network-mcp = {
            enable = true;
            settings = {
              management_prefixes = [ "192.0.2.0/24" ];
              sources = [ { name = "file"; type = "file"; path = "/etc/network-mcp/devices.yaml"; } ];
              rules = [ { match = "default"; read_ref = "ssh-read"; } ];
            };
            # ref name -> runtime path, e.g. from sops-nix or agenix
            credentials.ssh-read = "/run/secrets/network-mcp-ssh-read"; # config.sops.secrets.<name>.path
            # credentials.ssh-read = config.age.secrets.network-mcp-ssh-read.path;
            knownHostsFile = "/etc/network-mcp/known_hosts";
            bearerTokenFile = "/run/secrets/network-mcp-bearer";
          };
        }
      ];
    };
  };
}
```

The module:
- renders `settings` to the `--config` file (or takes `configFile`); it holds structure and ref names only;
- passes each credential and the bearer token through systemd `LoadCredential`, so no secret reaches the Nix store, argv or the environment, and refuses paths inside the store;
- serves streamable HTTP on `127.0.0.1:8232` as a hardened DynamicUser, and refuses a non-loopback `listenAddress` without `bearerTokenFile`;
- refuses empty `settings.management_prefixes` unless `settings.prefixes_ref` is set, and refuses a `prefixes_ref` without an entry in `credentials`. Use `prefixes_ref = "net-prefixes";` with `credentials.net-prefixes = "/run/secrets/net-prefixes";` to keep the prefixes out of the Nix store;
- gives the unit `StateDirectory=network-mcp`, the only place it can write: export destination paths must live under `/var/lib/network-mcp/`, and the module refuses a `settings.destinations` path elsewhere.
- passes each of `mibDirs` as `--mib-dir`.

`overlays.default` adds `pkgs.network-mcp`. To install only the CLI for stdio use on a workstation, set `services.network-mcp.installCli = true;` and leave `enable` off.

## Clients

Claude Code over stdio:

```json
{
  "mcpServers": {
    "network": {
      "command": "network-mcp",
      "args": ["--config", "/etc/network-mcp/config.yaml", "--known-hosts", "/etc/network-mcp/known_hosts"],
      "env": {"CREDENTIALS_DIRECTORY": "/run/secrets/network-mcp"}
    }
  }
}
```

Over HTTP, to the NixOS service:

```sh
claude mcp add --transport http network http://127.0.0.1:8232/mcp \
  --header "Authorization: Bearer $(cat ~/.config/network-mcp/bearer)"
```

By default the module also installs `/etc/claude-code/managed-settings.d/network-mcp.json`, so Claude Code runs the read tools (listed in `internal/tools/claude_read_tools.json`, which a test keeps in step) without a prompt. `network_change`, `network_export` and any `*_write` tool get the normal prompt, where "don't ask again" allows one for good. Set `claudeCode.serverName` if you added the server under another name, or `claudeCode.permissions = false` to skip it.

## Development

`nix develop` gives you Go, gopls, govulncheck and nixfmt. `nix flake check` builds the package and runs every test (the fixture guard included), the module evaluation checks and the VM test. `nix fmt` formats the Nix files.

The tests are hermetic: an in-process SSH server (`internal/sshfake`) replays fixture output on loopback, and an in-process SNMP v2c agent (`internal/snmpfake`) answers from the hand-made `.snmprec` files in `testdata/snmp`. There is no vendor image and no lab. The VM test (`nix build .#checks.x86_64-linux.vm-network -L`, under a minute with KVM) runs the module against a real OpenSSH server whose login shell is `cmd/fakecli`, a test-only build of the same fake that is never shipped, and against net-snmp `snmpd` serving the same `.snmprec` fixtures over v2c and v3 authPriv (SHA-256/AES).

## Public repo rule

This repository is public. Fixtures, docs and issues must never contain real hostnames, IPs, MACs, domains, serials, device counts, models or firmware versions. Use only:
- documentation values: RFC 5737 / 3849 / 7042 addresses, RFC 2606 names;
- `dev1`-style hostnames.

`TestFixturesAreSanitized` scans every file under `testdata/` and fails on anything else, and it runs in `nix flake check`. In `.snmprec` files it scans comments and values (hex decoded), not OIDs, so an address inside an OID index must be checked by hand. LibreNMS walks are GPL-3.0: use them for shape only.

## Fixtures

1. Put the capture in `testdata/raw/`, which is gitignored and skipped by the guard.
2. Sanitize it: `go run ./cmd/sanitize < testdata/raw/x.txt > testdata/<dir>/x.txt`. It replaces hostnames with `dev1`, `dev2`, …, addresses and domains with documentation values, and serials, usernames, model and firmware strings with placeholders. It drops login lines, banners, secret lines and timestamps. It prints nothing if the result still fails the guard.
3. Review the diff by hand: the guard catches formats, not meaning.
4. Commit only what `go test ./internal/fixtures` passes.

Third-party fixtures go under `testdata/third_party/<source>/` with the upstream `LICENSE`, a `SOURCE` file (URL, commit SHA, upstream path of each file) and, for Apache-2.0, a `NOTICE` that lists each file changed. They are sanitized like any other fixture. `cmd/sanitize` is a dev tool, not part of the shipped package.

## Licence

MIT. The embedded MIB modules in `internal/mib/mibs` keep their own IETF/IANA notices; see `NOTICE` for where each came from.
