"""Which servers to create configs for: plan detection, filters, sorting and limits."""

from __future__ import annotations

import logging
import random
import re
from dataclasses import dataclass
from pathlib import Path

from proton.vpn.session.servers.types import ServerFeatureEnum
from proton.vpn.session.session import VPNSession

from proton_wg.errors import UserError
from proton_wg.models import ServerItem
from proton_wg.options import Options
from proton_wg.servers.listfile import match_server_list, read_server_list, server_summary
from proton_wg.servers.naming import make_device_name
from proton_wg.servers.ports import assign_endpoint_ports
from proton_wg.servers.reachability import ping_filter
from proton_wg.ui import ui

logger = logging.getLogger(__name__)


@dataclass(frozen = True)
class ServerPolicy:
    """Which servers the account may use."""
    max_tier: int
    free_only: bool

    def tier_allowed(self, tier) -> bool:
        """--servers free: tier 0 only. all: every tier the plan can use."""
        return int(tier) == 0 if self.free_only else int(tier) <= self.max_tier


def resolve_server_policy(session: VPNSession, options: Options) -> ServerPolicy:
    """--servers all|free. Not given: 'all' for paid plans, 'free' for free accounts (read from the account)."""
    try:
        max_tier = int(session.vpn_account.max_tier)
    except (AttributeError, TypeError, ValueError):
        max_tier = 0
        ui.say("servers: could not read your plan from the account, assuming a free account (use --servers all to override)")
        if (options.servers == "all"):
            max_tier = 2  # the user asked for it explicitly, Proton still refuses servers the plan cannot use

    if (options.servers is None):
        options.servers = "all" if max_tier > 0 else "free"
        source = "detected from your plan"
    else:
        source = "from --servers"
    if (options.servers == "all" and max_tier == 0):
        ui.say("servers: your account is a free account, so only the free servers can be used. Using free servers.")
        options.servers = "free"

    policy = ServerPolicy(max_tier = max_tier, free_only = (options.servers == "free"))
    ui.say(f"servers: using {'FREE servers only' if policy.free_only else 'ALL servers your plan can use'} ({source}, account max tier {max_tier})")
    return policy


TYPE_CHOICES = ("normal", "secure-core", "tor", "p2p", "streaming", "ipv6", "all")


def server_kind(features) -> str:
    """The main type of a server: secure-core, tor or normal."""
    features = set(features)
    if (ServerFeatureEnum.SECURE_CORE in features):
        return "secure-core"
    if (ServerFeatureEnum.TOR in features):
        return "tor"
    return "normal"


def server_extras(features) -> list[str]:
    features = set(features)
    return [name for name, flag in (("p2p", ServerFeatureEnum.P2P), ("streaming", ServerFeatureEnum.STREAMING),
                                    ("ipv6", ServerFeatureEnum.IPV6)) if flag in features]


def type_matches(features, types) -> bool:
    """--type: a server is wanted when it has ANY of the chosen types. 'normal' = neither secure core nor Tor."""
    if (not types or "all" in types):
        return True
    kind, extras = server_kind(features), server_extras(features)
    return any(wanted == kind or wanted in extras for wanted in types)


def country_matches(server, options: Options) -> bool:
    return (not options.country_codes) or (server.exit_country in options.country_codes)


def rank_servers(servers, options: Options):
    """Best first. Default: by score (ties: lower ping), so a limit keeps the best servers.
    Without a ping test there is no score, so the lowest load comes first. --lowload / --lowping stay as asked."""
    if (options.low_load):
        servers.sort(key = lambda x: x.load)
    elif (options.low_ping):
        pass  # ping_filter already sorted by ping
    elif (options.ping):
        servers.sort(key = lambda x: (x.score is None, -(x.score or 0), x.ping if x.ping is not None else float("inf")))
    else:
        servers.sort(key = lambda x: (x.load is None, x.load or 0))
    return servers


def describe_filters(options: Options) -> str:
    """The filters in words, ie 'tor servers in NL, SE'."""
    types = [] if (not options.server_types or "all" in options.server_types) else list(options.server_types)
    text = (" or ".join(types) + " " if types else "") + "servers"
    if (options.country_codes):
        text += " in " + ", ".join(options.country_codes)
    if (options.feature):
        text += " with " + ", ".join(options.feature)
    return text


def warn_unavailable_countries(enabled, allowed, options: Options) -> None:
    """Say, per requested country, whether it is missing or only available on a higher plan."""
    for code in (options.country_codes or []):
        if (any(server.exit_country == code for server in allowed)):
            continue
        if (any(server.exit_country == code for server in enabled)):
            ui.say(f"country: {code} has servers, but none that your plan can use")
        else:
            ui.say(f"country: Proton has no servers in {code} (available: {', '.join(sorted({server.exit_country for server in enabled}))})")


def explain_empty_selection(enabled, policy: ServerPolicy, options: Options, wanted) -> UserError:
    """Nothing matched before any server was tested: say whether the plan is the reason."""
    what = describe_filters(options)
    blocked = [server for server in enabled if not policy.tier_allowed(server.tier) and wanted(server)]
    if (blocked):
        free_servers = [server for server in enabled if int(server.tier) == 0 and server_kind(server.features) == "normal"]
        free_where = ", ".join(sorted({server.exit_country for server in free_servers}))
        if (policy.max_tier == 0):
            return UserError(f"Your Free plan cannot use {what}: {len(blocked)} such server(s) exist, but only on paid plans.",
                             "Free accounts only have normal servers" + (f" in {free_where}" if free_where else "") +
                             ". Use --type normal and one of those countries, or upgrade your plan.")
        return UserError(f"No FREE servers match {what}; {len(blocked)} paid server(s) do.",
                         "You are limited to free servers (--servers free). Use --servers all to include the servers of your plan.")
    available = ", ".join(sorted({server.exit_country for server in enabled if policy.tier_allowed(server.tier)}))
    if (options.threshold < 100 and any(server.load > options.threshold for server in enabled)):
        return UserError(f"No {what} with a load of {options.threshold}% or less.", "Raise --threshold (-j).")
    return UserError(f"No {what} found.", "Available countries for your plan: " + (available or "none") + ".")


async def get_servers(session: VPNSession, options: Options, policy: ServerPolicy):
    logger.info("Fetching available VPN servers for client...")

    client_config = session.client_config
    server_features = options.features or set()

    # --from-list: a list file written by an earlier run IS the selection (the filters are skipped)
    list_entries = None
    list_path = Path(options.from_list) if options.from_list else None
    if (list_path is not None):
        if (not list_path.is_file()):
            raise UserError(f"The list file {list_path} does not exist.", "Every run writes one to <folder>/.proton-servers.json (see -d).")
        try:
            list_entries = read_server_list(list_path)
        except ValueError as e:
            raise UserError(str(e)) from e
    use_list = list_entries is not None

    enabled = [server for server in session.server_list.logicals if server.enabled]
    all_logicals = [server for server in enabled if policy.tier_allowed(server.tier)]

    def wanted(server) -> bool:
        """Every filter except the plan (the plan is checked separately, so a refusal can be explained)."""
        return ((server.load <= options.threshold)
                and country_matches(server, options)
                and type_matches(server.features, options.server_types)
                and ((options.entry_country_codes is None or len(options.entry_country_codes) == 0) or
                     (server.entry_country in options.entry_country_codes))
                and ((options.exit_country_codes is None or len(options.exit_country_codes) == 0) or
                     (server.exit_country in options.exit_country_codes))
                and (len(server_features) <= len(server.features))
                and (len(server_features & set(server.features)) == len(server_features)))

    if (not use_list):
        warn_unavailable_countries(enabled, all_logicals, options)
        if (not any(wanted(server) for server in all_logicals)):
            raise explain_empty_selection(enabled, policy, options, wanted)

    logical_servers = (server for server in all_logicals if (use_list or wanted(server)))

    servers = list()
    seen_servers = set()
    for logical_server in logical_servers:
        logger.debug(f"logical server: {vars(logical_server)}")

        for physical_server in logical_server.physical_servers:
            logger.debug(f"physical server: {vars(physical_server)}")

            new_server = ServerItem()
            new_server.name = logical_server.name
            new_server.load = logical_server.load
            new_server.tier = int(logical_server.tier)
            new_server.device_name = make_device_name(new_server.name, options.prefix, new_server.tier == 0)
            new_server.entry_ip = physical_server.entry_ip
            new_server.exit_ip = physical_server.exit_ip
            new_server.public_key = physical_server.x25519_pk
            new_server.exit_country = logical_server.exit_country
            new_server.entry_country = logical_server.entry_country
            new_server.kind = server_kind(logical_server.features)
            new_server.extras = server_extras(logical_server.features)

            logger.debug(f"internal server info: {vars(new_server)}")

            # Proton can list the same physical server more than once under one logical server
            identity = (new_server.name, new_server.entry_ip, new_server.exit_ip, new_server.public_key)
            if (identity in seen_servers):
                logger.debug(f"duplicate server entry skipped: {identity[:3]}")
                continue
            seen_servers.add(identity)

            servers.append(new_server)

    logger.info(f"Got matching servers: {len(servers)}")

    if (use_list):
        ignored = []
        if (options.country_codes): ignored.append("--country")
        if (options.entry_country_codes): ignored.append("-e")
        if (options.exit_country_codes): ignored.append("-x")
        if (options.feature): ignored.append("-f")
        if (options.threshold != 100): ignored.append("--threshold")
        if (options.unique_entry_ips): ignored.append("--uniqueentryips")
        if (options.low_load): ignored.append("--lowload")
        if (not options.limit_is_default): ignored.append("--limit")
        if (options.random != -1): ignored.append("--random")
        if (ignored):
            ui.say(f"  WARNING: you gave {', '.join(ignored)}, which have no effect together with --from-list.")

        servers = match_server_list(servers, list_entries, list_path)
        if (options.ping):
            reachable = await ping_filter(servers, options, client_config)
            servers = [x for x in servers if x in reachable]
        assign_ranks(servers)
        assign_endpoint_ports(servers, client_config, options)
        return servers

    # the order of the result filter and transform functions below is important
    # ie. given cmdline params "--limit 10 --uniqueentryips --random 2 --lowload" performs the following;
    # 1. filter results to unique entry ips
    # 2. sort remaining results by lowest loaded servers
    # 3. then truncate remaining results to 10 server configs
    # 4. then sort remaining results in random order and take the first 2
    # which results in creating 2 random configs from the 10 lowest loaded server configs based on unique entry ips

    # filter servers by unique entry ip
    if (options.unique_entry_ips):
        logger.info("Server list filter to unique entry ips")
        seen = set()
        servers[:] = [x for x in servers if x.entry_ip not in seen and not seen.add(x.entry_ip)]
        logger.debug(f"Server list length {len(servers)}")
        for server in servers:
            logger.debug(server_summary(server))

    # drop servers we cannot reach (the tests always connect directly, never through a proxy)
    if (options.ping):
        servers = await ping_filter(servers, options, client_config)

    # best first: by score by default, so the limit below keeps the best servers
    rank_servers(servers, options)

    # truncate to, at least, limit
    if (options.limit != -1):
        logger.info("Server list limit")
        total = len(servers)
        servers = servers[:options.limit]
        if (options.limit_is_default and total > options.limit):
            ui.say(f"limit: using the best {options.limit} of {total} usable servers (default limit). It is set to avoid Proton's rate limits and long cooldowns.")
            ui.say("  The list is sorted by score, so these are already the best ones and you rarely need more. Raise it with -i N (-i all = no limit).")
        logger.debug(f"Server list length {len(servers)}")
        for server in servers:
            logger.debug(server_summary(server))

    # the rank is the place in the scored list; it ends up in the config file name (03-NL-55.conf)
    assign_ranks(servers)

    # random list order and truncate
    if (options.random > 0):
        logger.info("Server list to random order")
        random.shuffle(servers)
        logger.info("Server list truncate")
        servers = servers[:options.random]
        logger.debug(f"Server list length {len(servers)}")
        for server in servers:
            logger.debug(server_summary(server))

    assign_endpoint_ports(servers, client_config, options)
    return servers


def assign_ranks(servers) -> None:
    for index, server in enumerate(servers, 1):
        server.rank = index


def parse_country_codes(values) -> list[str] | None:
    """--country: one or more two letter codes, separated by spaces and/or commas."""
    if (not values):
        return None
    codes = []
    for value in values:
        for part in re.split(r"[,;\s]+", str(value)):
            if (not part):
                continue
            if (len(part) != 2 or not part.isalpha() or not part.isascii()):
                raise ValueError(f"'{part}' is not a two letter country code (ie NL, SE, US)")
            if (part.upper() not in codes):
                codes.append(part.upper())
    return codes or None


def parse_server_types(values) -> tuple:
    if (not values):
        return ("normal",)
    types = []
    for value in values:
        for part in str(value).split(","):
            part = part.strip().lower().replace("_", "-").replace("securecore", "secure-core")
            if (not part):
                continue
            if (part not in TYPE_CHOICES):
                raise ValueError(f"'{part}' is not a server type. Choose from: {', '.join(TYPE_CHOICES)}")
            if (part not in types):
                types.append(part)
    return tuple(types) or ("normal",)


def parse_features(features: list[str]) -> set[ServerFeatureEnum]:
    if (features is None):
        return set()

    features_map = {
        "secure-core": ServerFeatureEnum.SECURE_CORE,
        "tor": ServerFeatureEnum.TOR,
        "p2p": ServerFeatureEnum.P2P,
        "streaming": ServerFeatureEnum.STREAMING,
        "ipv6": ServerFeatureEnum.IPV6,
    }

    try:
        return {
            features_map[feature.strip().lower()]
            for feature in features
        }
    except KeyError as e:
        raise ValueError(f"{e.args[0]} is not a supported feature.") from e


def parse_threshold(threshold: str) -> int:
    try:
        score = int(threshold)
    except ValueError as e:
        raise TypeError(f"{e.args[0]} is not a valid number") from e

    if (score > 100):
        raise ValueError("threshold cannot be greater than 100")

    return score
