"""Command line: argument parsing, validation and the program entry point."""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys
import traceback
from pathlib import Path

from proton_wg.app import run
from proton_wg.auth.session import configure_proton_loader
from proton_wg.errors import explain
from proton_wg.help_text import HELP_EPILOG
from proton_wg.net.ping import get_tcp_ports
from proton_wg.net.proxy import configure_proxy, redact_proxy, resolve_proxy, validate_proxy_url
from proton_wg.options import Options
from proton_wg.prefs import DEFAULT_LIMIT, Prefs, load_prefs, save_prefs
from proton_wg.ratelimit import COOLDOWN_REVOKE_START, parse_cooldown
from proton_wg.servers.ports import parse_endpoint_ports
from proton_wg.servers.scoring import SCORE_EXPLAIN
from proton_wg.servers.listfile import LIST_FILE_NAME
from proton_wg.servers.selection import TYPE_CHOICES, parse_country_codes, parse_features, parse_server_types, parse_threshold
from proton_wg.tui import run_config_tui
from proton_wg.ui import UiLogHandler, ui

# argparse names that differ from the Options field names
DEST_TO_FIELD = {
    "entrycountrycode": "entry_country_codes",
    "exitcountrycode": "exit_country_codes",
    "uniqueentryips": "unique_entry_ips",
    "lowload": "low_load",
    "pingmethod": "ping_method",
    "pingport": "ping_ports",
    "pingtimeout": "ping_timeout",
    "udpping": "udp_ping",
    "lowping": "low_ping",
    "bestscore": "best_score",
    "revokeall": "revoke_all",
    "revokecooldown": "revoke_cooldown",
    "fromlist": "from_list",
    "expirehours": "expire_hours",
    "endpointports": "endpoint_ports",
    "netshieldlevel": "netshield_level",
    "safemode": "safe_mode",
    "moderatenat": "moderate_nat",
    "portforwarding": "port_forwarding",
    "nologout": "no_logout",
    "portfiles": "port_files",
    "listfile": "list_file",
    "country": "country_codes",
    "type": "server_types",
    "renewdays": "renew_days",
    "certlimit": "cert_limit",
    "nocolor": "no_color",
    "list": "no_certs",
    "nocerts": "no_certs"
}


def parse_limit(text: str) -> int:
    """-i: a number, or 'all' for no limit (-1 cannot be typed as '-i -1': argparse takes it for the -1 option)."""
    if (text.strip().lower() in ("all", "none", "unlimited")):
        return -1
    try:
        return int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid limit '{text}', use a number or 'all'") from None


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog = "proton-wg",
        description = "Download WireGuard configs for ProtonVPN servers (all servers your plan can use, or the free servers only). "
                      "Logs in to your Proton account, optionally checks which servers you can reach, "
                      "and registers one certificate per server.",
        epilog = HELP_EPILOG,
        formatter_class = argparse.RawDescriptionHelpFormatter)

    account = parser.add_argument_group("account and connection")
    account.add_argument("-u", "--username", metavar = "USER", help = "Username for proton vpn account. If omitted: asked at sign in (not needed when a saved login exists)", default = None)
    account.add_argument("-p", "--password", metavar = "PASSWORD", help = "Password for proton vpn account (visible in shell history and ps! prefer the hidden prompt, which is used when this is omitted)", default = None)
    account.add_argument("-y", "--proxy", metavar = "URL", help = "HTTP proxy for all requests to Proton, ie http://host:8080 or http://user:pass@host:8080. If omitted: the proxy saved with --config, else the system wide HTTPS_PROXY / ALL_PROXY / HTTP_PROXY variables, else none. Pings and WireGuard tests never use a proxy", default = None)
    account.add_argument("-v", "--verbose", metavar = "LEVEL", help = "Verbosity level. 0 = no info or debug (default), 1 = info, 2 = debug (debug prints your private key)", default = 0, type = int)
    account.add_argument("-b", "--session", help = "Create session-scoped configs. Implies --nologout so session-scoped configs stay active", action = "store_true")
    account.add_argument("-g", "--nologout", help = "Do not log out of session. ie keep existing session-scoped configs active (this is already the default, see --remember)", action = "store_true")
    account.add_argument("--remember", help = "Keep the login after the run in Proton's own store (~/.config/Proton, shared with the Proton VPN app; only the session token, never your password), so the next run signs in without asking. Default on. --no-remember: sign in again with a private session that is never stored and is signed out at the end", action = argparse.BooleanOptionalAction, default = None)
    account.add_argument("--forget", help = "Log out of the stored login (also on Proton's side) and delete it, then exit. The login is kept by Proton's own libraries (shared with the Proton VPN app), so this signs that app out too. Nothing else is done: no sign in, no pings, no configs", action = "store_true")

    output = parser.add_argument_group("output and server list file")
    output.add_argument("-l", "--no-certs", dest = "nocerts", help = "Only test and score the servers and show the list: NO certificates and NO config files are created. (The list file is written on every run anyway.)", action = "store_true")
    output.add_argument("-d", "--dir", metavar = "DIR", help = "Directory to create config files in (created if missing). Default is './configs' (or the folder saved with --config)", default = None)
    output.add_argument("-r", "--prefix", metavar = "PREFIX", help = "Text to put in front of the config file names, which are COUNTRY-SERVERNUMBER, with -F added for free servers (ie NL-55-F.conf). The rank in the scored list is put in front of that: 03-NL-55.conf. Default: none", default = None)
    output.add_argument("--portfiles", help = "Write one config file per WireGuard port (ie NL-55-F-443.conf, NL-55-F-51820.conf) instead of one file with the other ports as commented '# Endpoint' lines. Same key in all of them. Note: Linux wg-quick limits the file name to 15 characters, long names need renaming there", action = argparse.BooleanOptionalAction, default = None)
    output.add_argument("--list-file", dest = "listfile", metavar = "FILE", help = "Where to write the JSON server list. Default: .proton-servers.json (hidden) inside --dir", default = None)
    output.add_argument("--from-list", dest = "fromlist", metavar = "FILE", help = "Use the servers in a list file written by an earlier run (delete rows you do not want) instead of the filters", default = None)
    output.add_argument("--config", help = "Open the settings menu (special server features, how many servers, types, countries, files, certificates, login, proxy), save them to ~/.config/proton-wg/config.json and exit. Command line flags still override saved settings", action = "store_true")

    looks = parser.add_argument_group("terminal output")
    looks.add_argument("--plain", help = "Classic line-by-line output: no colours, no live progress bars, every detail printed. Also used automatically when the output is not a terminal (redirected to a file or pipe)", action = "store_true")
    looks.add_argument("--no-color", dest = "nocolor", help = "Keep the live progress bars but turn colours off (the NO_COLOR environment variable does the same)", action = "store_true")

    tiers = parser.add_argument_group("server type and interrupted jobs")
    tiers.add_argument("--servers", choices = ["all", "free"], default = None, help = "Which servers to use: 'all' = every server your plan can use (default for paid plans), 'free' = free servers only (default for free accounts). Not given: detected from your account")
    tiers.add_argument("--resume", help = "An unfinished generation run is stored in .proton-job.json inside --dir. By default you are asked whether to continue it. --resume continues without asking, --no-resume discards it and starts a new job", action = argparse.BooleanOptionalAction, default = None)

    selection = parser.add_argument_group("server selection (ignored together with --from-list, except --ping)")
    selection.add_argument("-C", "--country", metavar = "CC", nargs = "+", help = "Only test servers in these countries: one or more two letter codes, ie --country NL SE US. (Servers are matched by the country they exit from.)", default = None)
    selection.add_argument("-T", "--type", metavar = "TYPE", nargs = "+", help = "Server types to use: " + ", ".join(TYPE_CHOICES) + ". Several allowed (a server matching any is used). Default: normal. 'all' = every type", default = None)
    selection.add_argument("-e", "--entrycountrycode", metavar = "CODE", help = "Country code for entry server. Can specify multiple", action = "append")
    selection.add_argument("-x", "--exitcountrycode", metavar = "CODE", help = "Country code for exit server. Can specify multiple", action = "append")
    selection.add_argument("-f", "--feature", metavar = "FEATURE", help = "Require a server feature. Secure-core, Tor, P2P, Ipv6 or Streaming. Can specify multiple", action = "append")
    selection.add_argument("-j", "--threshold", help = "Select servers where load is below the score (1-100)", type = parse_threshold, default = None, metavar = "SCORE")
    selection.add_argument("-1", "--uniqueentryips", help = "Filter to include only a single instance of each entry ip address", action = "store_true")
    selection.add_argument("-w", "--lowload", help = "Sort by lowest load instead of by score. Use with --limit to create configs for the lowest loaded servers", action = "store_true")
    selection.add_argument("-i", "--limit", metavar = "N", help = "Maximum number of configs, taken from the best scored servers. Default 15: it keeps you clear of Proton's rate limits and long cooldowns, and since servers are sorted by score you always get the best ones. Raise it if you want more, 'all' = no limit, 0 = create nothing", default = None, type = parse_limit)
    selection.add_argument("-m", "--random", metavar = "N", help = "Create N RANDOM configs from results after --uniqueentryips, --ping, --lowload and --limit applied", default = -1, type = int)

    ping = parser.add_argument_group("reachability check (pings go direct, not through --proxy)")
    ping.add_argument("--ping", help = "Test whether each server's entry IP is reachable from this machine and only use the reachable ones. ON by default, use --no-ping to turn it off.", action = argparse.BooleanOptionalAction, default = None)
    ping.add_argument("--pingmethod", help = "How to test: icmp (system ping), tcp (connect to --pingport) or either (default: runs BOTH, ICMP and every TCP port, and keeps a server if at least one of them answers)", choices = ["icmp", "tcp", "either"], default = "either")
    ping.add_argument("--pingport", metavar = "PORTS", help = "TCP ports for the tcp test: 'auto' (default) tests every TCP port Proton advertises, or give a list like 443,8443. A server counts as reachable if any port answers", default = "auto")
    ping.add_argument("--pingtimeout", metavar = "SECONDS", help = "Seconds to wait for each ping test. Default 2", type = float, default = 2.0)
    ping.add_argument("--udpping", help = "During config generation, test every WireGuard UDP port with a real WireGuard handshake right after the key is registered, and use the ports that answer as endpoints (lowest latency first). ON by default, use --no-udpping to turn it off. Not possible with --no-certs: a WireGuard server only answers a key it knows", action = argparse.BooleanOptionalAction, default = None)
    ping.add_argument("--lowping", help = "Sort reachable servers by lowest ping first (implies --ping). Use with --limit", action = "store_true")
    ping.add_argument("--bestscore", help = "Sort reachable servers by highest score first (implies --ping). This is the default order. " + SCORE_EXPLAIN.replace("%", "%%"), action = "store_true")

    limits = parser.add_argument_group("rate limiting and expiry")
    limits.add_argument("--cooldown", metavar = "auto|MINUTES", help = "Wait between certificate requests. Default 'auto': starts at 5 seconds and only grows after a rate limit (HTTP 429: 10 s, 30 s, 60 s, 120 s, 300 s, 600 s), then slowly drops back again. A number is the starting wait in MINUTES instead, ie 0.5 or 1 (0 = no waiting until a rate limit happens). The request that was rate limited is always retried", default = "auto")
    limits.add_argument("--revokeall", help = "BEFORE generating, revoke ALL persistent certificates (WireGuard keys/configs) on the account, also ones made on the Proton website. Asks for confirmation when run in a terminal. Config files already on disk stop working, and nothing counts as 'already covered' afterwards. If Proton refuses, nothing is generated", action = "store_true")
    limits.add_argument("--revokecooldown", metavar = "SECONDS", help = "Starting wait in seconds between revoke requests; it grows after a rate limit just like --cooldown. Default: 3 seconds with --cooldown auto, otherwise one sixth of --cooldown", type = float, default = None)
    limits.add_argument("--force", help = "Create a new certificate and config for every selected server even when one already exists (in --dir or on the account)", action = "store_true")
    limits.add_argument("--renew-days", dest = "renewdays", metavar = "DAYS", help = "Existing certificates that expire within this many days (or already expired) are renewed: a new certificate replaces the config file. Default 7", type = int, default = None)
    limits.add_argument("--prune", help = "At the end, revoke the certificates and delete the configs (made by this tool, in --dir) of servers that are not in the current list. Default: ask in a terminal, do nothing otherwise. --no-prune never asks", action = argparse.BooleanOptionalAction, default = None)
    limits.add_argument("--replace-lost", dest = "replace_lost", help = "A valid certificate on the account whose config is lost cannot be rebuilt (Proton shows a private key only once). With this, the old certificate is revoked and a new one issued in its place. It stops any other device that uses the old one", action = argparse.BooleanOptionalAction, default = None)
    limits.add_argument("--cert-limit", dest = "certlimit", metavar = "N", help = "How many persistent certificates your account may hold, used to warn before the limit is exceeded. Default: assumed from your plan (see --help below)", type = int, default = None)
    limits.add_argument("-z", "--expirehours", metavar = "HOURS", help = "Config expiry in hours. Default 8760 (365 x 24 hours)", default = (24 * 365), type = int)

    wireguard = parser.add_argument_group("WireGuard config options")
    wireguard.add_argument("-t", "--port", metavar = "PORT", help = "Default WireGuard UDP port, checked against the list Proton returns for your account (normally 443, 88, 1224, 51820, 500, 4500). Default: 51820 if allowed, else 443, else the first allowed port. Used for the Endpoint when no TCP-confirmed port is available", default = None, type = int)
    wireguard.add_argument("--endpointports", metavar = "PORTS", help = "WireGuard UDP ports to write into each config: 'auto' (default) uses the allowed WireGuard ports that also answered the TCP test, or give a list like 443,51820 (first = active Endpoint, the rest are commented alternatives)", default = "auto")
    wireguard.add_argument("-s", "--netshieldlevel", metavar = "LEVEL", help = "Enable NetShield. 0 = No (default), 1 = Block malware, 2 = Block malware, ads and trackers. Overrides the saved setting", default = None, type = int, choices = [0, 1, 2])
    wireguard.add_argument("-a", "--safemode", help = "Enable safe mode / non-standard ports", action = "store_true")
    wireguard.add_argument("-n", "--moderatenat", help = "Enable moderate NAT", action = "store_true")
    wireguard.add_argument("-o", "--portforwarding", help = "Enable natpmp port forwarding", action = "store_true")
    wireguard.add_argument("-c", "--accelerator", help = "Disable vpn accelerator", action = "store_const", const = False, default = None)
    return parser


def parse_args(argv: list[str] | None = None, prefs: Prefs | None = None) -> Options:
    """Parse and validate the command line. A typo is reported before anything is asked or sent."""
    parser = build_parser()
    namespace = parser.parse_args(argv)

    try:
        features = parse_features(namespace.feature)
        get_tcp_ports(namespace.pingport)  # 'auto' is resolved later, once Proton's port list is known
        if (namespace.endpointports.strip().lower() != "auto"):
            parse_endpoint_ports(namespace.endpointports)
    except ValueError as e:
        parser.error(str(e))
    if (namespace.pingtimeout <= 0):
        parser.error("--pingtimeout must be greater than 0")
    try:
        cooldown_base = parse_cooldown(namespace.cooldown)
    except ValueError as e:
        parser.error(str(e))
    if (namespace.revokecooldown is not None and namespace.revokecooldown < 0):
        parser.error("--revokecooldown cannot be negative")
    if (namespace.renewdays is not None and namespace.renewdays < 0):
        parser.error("--renew-days cannot be negative")
    if (namespace.certlimit is not None and namespace.certlimit < 1):
        parser.error("--cert-limit must be at least 1")
    if (namespace.limit is not None and namespace.limit < -1):
        parser.error("--limit must be -1 (no limit), 0 or more")
    if (namespace.proxy):
        try:
            validate_proxy_url(namespace.proxy.strip())
        except ValueError as e:
            parser.error(str(e))

    # saved settings (--config) fill in what the command line did not say; the command line always wins
    prefs = prefs if prefs is not None else load_prefs()
    try:
        country_codes = parse_country_codes(namespace.country)
    except ValueError as e:
        parser.error(str(e))
    try:
        server_types = parse_server_types(namespace.type)
    except ValueError as e:
        parser.error(str(e))
    if (namespace.country is None and prefs.countries):
        try:
            country_codes = parse_country_codes([prefs.countries])
        except ValueError:
            ui.say(f"config: WARNING the saved countries '{prefs.countries}' are not valid and are ignored")
    if (namespace.type is None):
        try:
            server_types = parse_server_types([prefs.server_types])
        except ValueError:
            ui.say(f"config: WARNING the saved server type '{prefs.server_types}' is not valid and is ignored")
    proxy, proxy_warnings = resolve_proxy(namespace.proxy, prefs.proxy)

    values = {DEST_TO_FIELD.get(name, name): value for name, value in vars(namespace).items()}
    values["features"] = features
    values["country_codes"] = country_codes
    values["server_types"] = server_types
    values["limit"] = prefs.limit if namespace.limit is None else namespace.limit
    values["limit_is_default"] = namespace.limit is None and values["limit"] == DEFAULT_LIMIT  # nobody chose it: the notice explains it
    values["dir"] = prefs.dir if namespace.dir is None else namespace.dir
    values["prefix"] = prefs.prefix if namespace.prefix is None else namespace.prefix
    values["port_files"] = prefs.port_files if namespace.portfiles is None else namespace.portfiles
    values["threshold"] = prefs.threshold if namespace.threshold is None else namespace.threshold
    values["ping"] = prefs.ping if namespace.ping is None else namespace.ping
    values["udp_ping"] = prefs.udp_ping if namespace.udpping is None else namespace.udpping
    values["remember"] = prefs.remember if namespace.remember is None else namespace.remember
    values["renew_days"] = prefs.renew_days if namespace.renewdays is None else namespace.renewdays
    values["cert_limit"] = namespace.certlimit if namespace.certlimit is not None else (prefs.cert_limit or None)
    values["replace_lost"] = prefs.replace_lost if namespace.replace_lost is None else namespace.replace_lost
    values["prune"] = namespace.prune if namespace.prune is not None else {"ask": None, "always": True, "never": False}[prefs.prune]
    values["netshield_level"] = prefs.netshield if namespace.netshieldlevel is None else namespace.netshieldlevel
    values["safe_mode"] = bool(namespace.safemode or prefs.safe_mode)
    values["moderate_nat"] = bool(namespace.moderatenat or prefs.moderate_nat)
    values["port_forwarding"] = bool(namespace.portforwarding or prefs.port_forwarding)
    values["accelerator"] = False if namespace.accelerator is False else prefs.accelerator
    values["proxy"] = proxy.url if proxy else None
    values["proxy_source"] = proxy.source if proxy else ""
    values["proxy_warnings"] = proxy_warnings
    values["cooldown_base"] = cooldown_base
    values["revoke_base"] = (namespace.revokecooldown if (namespace.revokecooldown is not None)
                             else (COOLDOWN_REVOKE_START if str(namespace.cooldown).strip().lower() == "auto" else cooldown_base / 6))
    values["list_path"] = namespace.listfile or str(Path(values["dir"]) / LIST_FILE_NAME)
    values["username"] = (namespace.username or "").strip()
    values["password"] = namespace.password or ""

    options = Options(**values)
    if (options.low_ping or options.best_score):
        options.ping = True
    # keep the login for the next run unless asked not to. Session-scoped configs need the session to stay anyway
    options.no_logout = bool(options.no_logout or options.session or (options.remember and not options.forget))
    return options


def configure_logging(verbose: int) -> None:
    """Log lines go through the UI so they do not tear the progress bar apart."""
    package_logger = logging.getLogger("proton_wg")
    package_logger.setLevel(logging.ERROR if verbose == 0 else (logging.INFO if verbose == 1 else logging.DEBUG))
    if (not package_logger.handlers):
        handler = UiLogHandler()
        handler.setFormatter(logging.Formatter("[%(asctime)s: %(levelname)s] %(message)s"))
        package_logger.addHandler(handler)


def run_config(options: Options) -> int:
    """--config: the settings checklist."""
    saved = run_config_tui(load_prefs())
    if (saved is None):
        ui.say("config: nothing saved.")
        return 0
    path = save_prefs(saved)
    ui.say(f"config: saved to {path}")
    ui.say("  Your sign in is not stored there, it stays in Proton's own store.")
    return 0


def main(argv: list[str] | None = None) -> int:
    exit_code = 0
    verbose = 0
    try:
        options = parse_args(argv)
        verbose = options.verbose

        ui.setup(no_color = options.no_color, plain = options.plain, verbose = options.verbose)
        if (options.config):
            return run_config(options)  # the settings menu has its own box
        ui.banner("Proton VPN WireGuard Config Generator")
        configure_logging(options.verbose)
        logger = logging.getLogger(__name__)

        # never log the password or proxy credentials
        safe_options = vars(options).copy()
        safe_options["password"] = "***"
        if (safe_options.get("proxy")):
            safe_options["proxy"] = redact_proxy(safe_options["proxy"])
        logger.debug(f"options: {safe_options}")

        for warning in options.proxy_warnings:
            ui.say(warning)
        if (options.proxy):
            configure_proxy(options.proxy.strip(), options.proxy_source, keep_no_proxy = options.proxy_source.startswith("environment"))
            ui.say(f"proxy: Proton requests go through {redact_proxy(options.proxy)} ({options.proxy_source}). Server tests always connect directly.")

        configure_proton_loader()

        exit_code = asyncio.run(run(options))
    except KeyboardInterrupt:
        ui.reset()
        ui.say("\ninterrupted. If configs were being generated, run again to continue where it stopped.")
        exit_code = 130
    except Exception as e:
        ui.reset()
        problem = explain(e)
        ui.error(problem.message, problem.hint)
        if (verbose >= 2):
            ui.say(traceback.format_exc())
        exit_code = 1
    finally:
        ui.finish()  # closes the box and prints the whole log on the normal screen

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
