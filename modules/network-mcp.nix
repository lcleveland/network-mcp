{
  config,
  lib,
  pkgs,
  ...
}:
let
  inherit (lib)
    mkIf
    mkOption
    mkEnableOption
    types
    optional
    optionals
    literalExpression
    ;
  cfg = config.services.network-mcp;
  yaml = pkgs.formats.yaml { };
  groups = [
    "core"
    "cli"
    "netconf"
    "export"
    "change"
    "snmp"
  ];
  isLoopback = a: a == "::1" || a == "localhost" || lib.hasPrefix "127." a;
  inStore = p: p != null && lib.hasPrefix builtins.storeDir p;
  staticUser = cfg.user != null;
  secretPaths =
    lib.attrValues cfg.credentials ++ optional (cfg.bearerTokenFile != null) cfg.bearerTokenFile;
  stateDir = "/var/lib/network-mcp";
  outsideState = lib.filter (p: !(lib.hasPrefix "${stateDir}/" p)) (
    lib.catAttrs "path" (lib.attrValues (cfg.settings.destinations or { })) # s3 has none
  );
  # Hostnames of the NetBox sources; an IPv6 literal ([...]) doesn't match and needs no lookup.
  netboxHosts = lib.concatMap (s: lib.toList (builtins.match "[a-z]+://([^]/:[]+).*" (s.url or ""))) (
    builtins.filter (s: (s.type or "") == "netbox") (cfg.settings.sources or [ ])
  );
  writeRefs = map (r: r.write_ref) (builtins.filter (r: r ? write_ref) (cfg.settings.rules or [ ]));
  configFile =
    if cfg.configFile != null then cfg.configFile else yaml.generate "network-mcp.yaml" cfg.settings;

  args = [
    "--http"
    "--addr"
    (
      if lib.hasInfix ":" cfg.listenAddress then
        "[${cfg.listenAddress}]:${toString cfg.port}"
      else
        "${cfg.listenAddress}:${toString cfg.port}"
    )
    "--path"
    cfg.path
    "--config"
    "${configFile}"
    "--tool-groups"
    (lib.concatStringsSep "," cfg.toolGroups)
    "--request-timeout"
    cfg.requestTimeout
    "--log-level"
    cfg.logLevel
    "--max-pending-changes"
    (toString cfg.maxPendingChanges)
  ]
  ++ optional cfg.allowAdhoc "--allow-adhoc"
  ++ optional cfg.allowConfig "--allow-config"
  ++ optional cfg.allowSave "--allow-save"
  ++ lib.concatMap (d: [
    "--mib-dir"
    d
  ]) cfg.mibDirs
  ++ optionals (cfg.knownHostsFile != null) [
    "--known-hosts"
    cfg.knownHostsFile
  ]
  ++ cfg.extraArgs;
in
{
  options.services.network-mcp = {
    enable = mkEnableOption "the network MCP server (streamable HTTP)";

    package = mkOption {
      type = types.package;
      default = pkgs.callPackage ../pkgs/network-mcp.nix { };
      defaultText = literalExpression "pkgs.network-mcp";
      description = "The network-mcp package.";
    };

    settings = mkOption {
      inherit (yaml) type;
      default = { };
      example = literalExpression ''
        {
          management_prefixes = [ "192.0.2.0/24" ];
          sources = [ { name = "file"; type = "file"; path = "/etc/network-mcp/devices.yaml"; } ];
          rules = [ { match = "default"; read_ref = "ssh-read"; } ];
          destinations.local = { type = "dir"; path = "/var/lib/network-mcp/export"; };
        }
      '';
      description = ''
        The config file, rendered as YAML and passed with `--config`. It holds
        structure and credential ref names only, never secrets.

        To keep the prefixes out of the world-readable Nix store, set
        `prefixes_ref` instead of `management_prefixes` and `adhoc_prefixes`
        (not both): a ref name, with an entry in `credentials`, holding JSON
        `{"management_prefixes": [...], "adhoc_prefixes": [...]}`
        (`adhoc_prefixes` optional).

        Or let a NetBox source supply them: `management_prefixes = { tag =
        "..."; }` (or `role`) on that source reads the matching IPAM prefixes
        at startup. Any file list is then only the fallback for an
        unreachable NetBox, and NetBox write access decides where the server
        may connect.

        Export destination paths (`dir`, and `git`'s local repo) must live
        under `/var/lib/network-mcp/` (the unit's `StateDirectory`); the
        hardened unit can write nowhere else. A `git` or `s3` destination's
        `credential` is a ref name: give it an entry in `credentials`. A
        `git` ssh:// remote needs `known_hosts`, a file pinning the remote's
        host key, outside /home (the unit cannot read it).
      '';
    };
    configFile = mkOption {
      type = types.nullOr types.path;
      default = null;
      description = "Use this config file instead of rendering `settings`.";
    };

    credentials = mkOption {
      type = types.attrsOf types.str;
      default = { };
      example = {
        ssh-read = "/run/secrets/network-mcp-ssh-read";
      };
      description = ''
        Credential refs: ref name to a runtime path holding its JSON (device
        logins, and export sinks: git `{username?, private_key}` for ssh or
        `{username?, token}` for https; s3 `{access_key_id,
        secret_access_key, session_token?}`). Each is
        passed via systemd `LoadCredential`, so it never enters the Nix store,
        argv or the environment. Use sops-nix, agenix or a root-owned 0400 file.
      '';
    };
    knownHostsFile = mkOption {
      type = types.nullOr types.str;
      default = null;
      example = "/etc/network-mcp/known_hosts";
      description = "known_hosts file pinning each device's SSH host key (by IP). Required if any device uses SSH.";
    };

    toolGroups = mkOption {
      type = types.listOf (types.enum groups);
      default = groups;
      description = "Tool groups to register. `core` is always on.";
    };

    allowAdhoc = mkOption {
      type = types.bool;
      default = false;
      description = ''
        Accept an IP literal inside `settings.adhoc_prefixes` (or the
        `adhoc_prefixes` of `settings.prefixes_ref`) as a device (generic
        read-only driver, credentials from the `adhoc` rule).
      '';
    };

    allowConfig = mkOption {
      type = types.bool;
      default = false;
      description = ''
        Register `network_change`, which plans config changes on IOS-XE and
        NX-OS devices and applies them on IOS-XE (under a device-side revert
        timer) with each device's `write_ref` behind a management-plane
        denylist. Every `write_ref` named in `settings.rules` must be in
        `credentials`.
      '';
    };
    allowSave = mkOption {
      type = types.bool;
      default = false;
      description = ''
        Add the `network_change` action `save` (`copy running-config
        startup-config`), allowed only at the running config of the last
        change this server confirmed on the device. Needs `allowConfig`.
      '';
    };
    maxPendingChanges = mkOption {
      type = types.ints.positive;
      default = 1;
      description = "Applied but unconfirmed changes allowed at once.";
    };
    mibDirs = mkOption {
      type = types.listOf types.str;
      default = [ ];
      example = [ "/etc/network-mcp/mibs" ];
      description = ''
        Directories of extra MIB modules (for example vendor MIBs), each passed
        as `--mib-dir` and loaded at startup on top of the built-in IETF/IANA
        set. A module that fails to parse refuses startup.
      '';
    };

    listenAddress = mkOption {
      type = types.str;
      default = "127.0.0.1";
      description = "Address to listen on. A non-loopback address requires bearerTokenFile.";
    };
    port = mkOption {
      type = types.port;
      default = 8232;
      description = "TCP port for the MCP endpoint.";
    };
    path = mkOption {
      type = types.str;
      default = "/mcp";
      description = "URL path of the MCP endpoint.";
    };
    bearerTokenFile = mkOption {
      type = types.nullOr types.str;
      default = null;
      example = "/run/secrets/network-mcp-bearer";
      description = ''
        Runtime path to a shared secret HTTP clients must send as
        `Authorization: Bearer <token>`. Required for a non-loopback listener.
        `/healthz` stays open.
      '';
    };
    openFirewall = mkOption {
      type = types.bool;
      default = false;
      description = "Open port in the firewall.";
    };

    requestTimeout = mkOption {
      type = types.str;
      default = "30s";
      description = "Timeout for a single device request, as a Go duration.";
    };
    logLevel = mkOption {
      type = types.enum [
        "debug"
        "info"
        "warn"
        "error"
      ];
      default = "info";
      description = "Log verbosity. Audit events are always logged.";
    };

    user = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Run as this user instead of a systemd DynamicUser.";
    };
    group = mkOption {
      type = types.nullOr types.str;
      default = cfg.user;
      defaultText = literalExpression "config.services.network-mcp.user";
      description = "Group to run as when user is set.";
    };

    installCli = mkOption {
      type = types.bool;
      default = cfg.enable;
      defaultText = literalExpression "config.services.network-mcp.enable";
      description = ''
        Put the binary on the system PATH. Set this with enable = false on a
        workstation that only spawns the server over stdio from an MCP client.
      '';
    };
    extraArgs = mkOption {
      type = types.listOf types.str;
      default = [ ];
      description = "Extra command-line arguments. Never put a secret here.";
    };
    claudeCode = {
      permissions = mkOption {
        type = types.bool;
        default = true;
        description = ''
          Install a Claude Code managed-settings drop-in that allows this server's
          read tools without a prompt. network_change, network_export and any
          *_write tool get Claude Code's normal prompt, where "don't ask again"
          can allow one for good. Rules use claudeCode.serverName.
        '';
      };
      serverName = mkOption {
        type = types.str;
        default = "network";
        description = "The name the server was added to Claude Code under (`claude mcp add ... <name> ...`).";
      };
    };
  };

  config = lib.mkMerge [
    (mkIf cfg.installCli { environment.systemPackages = [ cfg.package ]; })

    (mkIf ((cfg.enable || cfg.installCli) && cfg.claudeCode.permissions) {
      environment.etc."claude-code/managed-settings.d/network-mcp.json".text =
        let
          t = "mcp__${cfg.claudeCode.serverName}__";
        in
        builtins.toJSON {
          permissions = {
            # Reads only, by name: an ask rule would beat any later "don't ask again".
            allow = map (n: "${t}${n}") (lib.importJSON ../internal/tools/claude_read_tools.json);
          };
        };
    })

    (mkIf cfg.enable {
      assertions = [
        {
          assertion = lib.all (p: lib.hasPrefix "/" p) secretPaths;
          message = "services.network-mcp: credentials and bearerTokenFile must be absolute runtime paths.";
        }
        {
          assertion = !lib.any inStore secretPaths;
          message = "services.network-mcp: credential and token files must not live in ${builtins.storeDir}, which is world-readable. Use sops-nix, agenix or a root-owned 0400 file.";
        }
        {
          assertion = isLoopback cfg.listenAddress || cfg.bearerTokenFile != null;
          message = "services.network-mcp.listenAddress is ${cfg.listenAddress} (not loopback) without bearerTokenFile; the server refuses to start unauthenticated on a network address.";
        }
        {
          assertion =
            cfg.configFile != null
            || (cfg.settings.management_prefixes or [ ]) != [ ]
            || cfg.settings ? prefixes_ref
            || lib.any (s: s ? management_prefixes) (cfg.settings.sources or [ ]);
          message = "services.network-mcp.settings.management_prefixes is empty, prefixes_ref is unset and no NetBox source sets management_prefixes; the server connects only to devices inside them.";
        }
        {
          assertion =
            cfg.configFile != null
            || !(cfg.settings ? prefixes_ref)
            || cfg.credentials ? ${cfg.settings.prefixes_ref};
          message = "services.network-mcp.settings.prefixes_ref needs an entry in credentials.";
        }
        {
          assertion =
            !cfg.allowConfig || cfg.configFile != null || lib.all (r: cfg.credentials ? ${r}) writeRefs;
          message = "services.network-mcp.allowConfig: every write_ref in settings.rules needs an entry in credentials.";
        }
        {
          assertion = !cfg.allowSave || cfg.allowConfig;
          message = "services.network-mcp.allowSave needs allowConfig.";
        }
        {
          assertion = !staticUser || cfg.group != null;
          message = "services.network-mcp.group must be set when user is set.";
        }
        {
          assertion = outsideState == [ ];
          message = "services.network-mcp.settings.destinations: path ${toString outsideState} is not under ${stateDir}/, the only directory the unit can write.";
        }
        {
          assertion = lib.hasPrefix "/" cfg.path;
          message = "services.network-mcp.path must begin with a slash.";
        }
      ];

      warnings =
        optional (cfg.openFirewall && isLoopback cfg.listenAddress)
          "services.network-mcp.openFirewall has no effect while listenAddress is loopback (${cfg.listenAddress})."
        ++ optional cfg.allowConfig "services.network-mcp.allowConfig is on: MCP clients can change the configuration of devices with a write_ref.";

      users = mkIf staticUser {
        users.${cfg.user} = {
          isSystemUser = true;
          group = cfg.group;
        };
        groups.${cfg.group} = { };
      };

      systemd.services.network-mcp = {
        description = "Network MCP server";
        documentation = [ "https://github.com/lcleveland/network-mcp" ];
        wantedBy = [ "multi-user.target" ];
        after = [ "network-online.target" ];
        wants = [ "network-online.target" ];
        # NetBox is read once, at start, and network-online.target doesn't mean DNS
        # resolves yet: wait up to 60 s per NetBox host so the server doesn't start
        # on the fallback list. Never fails the start.
        preStart = lib.concatMapStrings (host: ''
          resolved=
          for _ in $(seq 60); do
            if ${pkgs.getent}/bin/getent hosts ${lib.escapeShellArg host} >/dev/null; then resolved=1; break; fi
            sleep 1
          done
          [ -n "$resolved" ] || echo "${host} did not resolve within 60s; starting with the fallback prefixes" >&2
        '') netboxHosts;
        serviceConfig = {
          Type = "exec";
          ExecStart = "${lib.getExe cfg.package} ${lib.escapeShellArgs args}";
          Restart = "on-failure";
          RestartSec = 5;
          LoadCredential =
            lib.mapAttrsToList (name: p: "${name}:${p}") cfg.credentials
            ++ optional (cfg.bearerTokenFile != null) "http-auth-token:${cfg.bearerTokenFile}";

          User = mkIf staticUser cfg.user;
          Group = mkIf staticUser cfg.group;
          DynamicUser = !staticUser;
          # export destinations; writable under ProtectSystem=strict
          StateDirectory = "network-mcp";
          StateDirectoryMode = "0700";

          AmbientCapabilities = [ "" ];
          CapabilityBoundingSet = [ "" ];
          DevicePolicy = "closed";
          LockPersonality = true;
          MemoryDenyWriteExecute = true;
          NoNewPrivileges = true;
          PrivateDevices = true;
          PrivateTmp = true;
          PrivateUsers = true;
          ProcSubset = "pid";
          ProtectClock = true;
          ProtectControlGroups = true;
          ProtectHome = true;
          ProtectHostname = true;
          ProtectKernelLogs = true;
          ProtectKernelModules = true;
          ProtectKernelTunables = true;
          ProtectProc = "invisible";
          ProtectSystem = "strict";
          RemoveIPC = true;
          # Outbound TCP (SSH) and UDP (DNS, SNMP) to devices. AF_NETLINK: Go's
          # pure resolver reads interface addresses.
          RestrictAddressFamilies = [
            "AF_INET"
            "AF_INET6"
            "AF_NETLINK"
          ];
          RestrictNamespaces = true;
          RestrictRealtime = true;
          RestrictSUIDSGID = true;
          SystemCallArchitectures = "native";
          SystemCallFilter = [
            "@system-service"
            "~@privileged"
            "~@resources"
          ];
          UMask = "0077";
          SocketBindDeny = "any";
          # gosnmp binds its client socket to port 0, which `any` denies
          SocketBindAllow = [
            "tcp:${toString cfg.port}"
          ]
          ++ optional (lib.elem "snmp" cfg.toolGroups) "udp";
        };
      };

      networking.firewall.allowedTCPPorts = mkIf cfg.openFirewall [ cfg.port ];
    })
  ];
}
