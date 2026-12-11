"""Which servers to create configs for: plan detection, filters, sorting and limits."""

from __future__ import annotations

import logging
import random
from dataclasses import dataclass
from pathlib import Path

from proton.vpn.session.servers.types import ServerFeatureEnum
from proton.vpn.session.session import VPNSession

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


async def get_servers(session: VPNSession, options: Options, policy: ServerPolicy):
    logger.info("Fetching available VPN servers for client...")

    client_config = session.client_config
    server_features = options.features or set()

    # when a list file is in use it IS the selection: skip the threshold, country and feature filters
    list_entries = None
    list_path = Path(options.list_path)
    if (not options.list_only and not options.ignore_list):
        if (list_path.is_file()):
            list_entries = read_server_list(list_path)
        elif (options.list_file is not None):
            raise FileNotFoundError(f"List file {list_path} does not exist. Create it with -l first")
    use_list = list_entries is not None

    logical_servers = (
        server
        for server in session.server_list.logicals
        if server.enabled
        and policy.tier_allowed(server.tier)  # --servers free: tier 0 only, all: every tier the plan can use
        and (use_list or (
            (server.load <= options.threshold)
            and ((options.entry_country_codes is None or len(options.entry_country_codes) == 0) or
                 (server.entry_country in options.entry_country_codes))
            and ((options.exit_country_codes is None or len(options.exit_country_codes) == 0) or
                 (server.exit_country in options.exit_country_codes))
            and (len(server_features) <= len(server.features))
            and (len(server_features & set(server.features)) == len(server_features))
        ))
    )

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
        ui.say(f"list file mode: {list_path} exists, so ONLY the servers listed in it are used.")
        ui.say("  To pick servers with the filter options instead, delete the file or add --ignorelist.")
        ignored = []
        if (options.entry_country_codes): ignored.append("-e")
        if (options.exit_country_codes): ignored.append("-x")
        if (options.feature): ignored.append("-f")
        if (options.threshold != 100): ignored.append("--threshold")
        if (options.unique_entry_ips): ignored.append("--uniqueentryips")
        if (options.low_load): ignored.append("--lowload")
        if (options.limit != -1): ignored.append("--limit")
        if (options.random != -1): ignored.append("--random")
        if (ignored):
            ui.say(f"  WARNING: you gave {', '.join(ignored)}, which have no effect while the list file is used.")

        servers = match_server_list(servers, list_entries, list_path)

        if (options.reping):
            for server in servers:
                server.ping = server.icmp_ok = server.icmp_rtt = server.open_ports = server.score = None

        from_file = [x for x in servers if x.ping is not None]
        to_ping = [x for x in servers if x.ping is None] if options.ping else []

        if (from_file):
            for server in from_file:
                details = []
                if (server.icmp_ok):
                    details.append(f"icmp {server.icmp_rtt:.0f}ms")
                if (server.open_ports):
                    details.append("tcp " + ",".join(f"{port}:{rtt:.0f}ms" for port, rtt in sorted(server.open_ports.items())))
                ui.detail(f"  from file: {server.device_name} {server.entry_ip} {server.ping:.0f} ms score={server.score} [{', '.join(details)}]")

        if (to_ping):
            reachable = await ping_filter(to_ping, options, client_config)
            servers = [x for x in servers if x.ping is not None or x in reachable]
        elif (options.best_score or options.low_ping):
            if (all(x.ping is not None for x in servers)):
                servers.sort(key = (lambda x: (-x.score, x.ping)) if options.best_score else (lambda x: x.ping))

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

    # drop servers we cannot reach (optionally sorted by lowest ping first)
    # note: --lowload below is a stable sort, so it takes priority and keeps ping order for equal loads
    if (options.ping):
        servers = await ping_filter(servers, options, client_config)

    # sort by lowest loaded servers first
    if (options.low_load):
        logger.info("Server list sorted ascending by load")
        servers.sort(key = lambda x: x.load)
        logger.debug(f"Server list length {len(servers)}")
        for server in servers:
            logger.debug(server_summary(server))

    # truncate to, at least, limit
    if (options.limit != -1):
        logger.info("Server list limit")
        servers = servers[:options.limit]
        logger.debug(f"Server list length {len(servers)}")
        for server in servers:
            logger.debug(server_summary(server))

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
