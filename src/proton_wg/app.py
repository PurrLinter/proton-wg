"""Top level flow of one run."""

from __future__ import annotations

import logging
import traceback

from proton_wg.auth.session import forget_login, login, logout
from proton_wg.errors import explain
from proton_wg.jobs import job_path, offer_resume, servers_from_job
from proton_wg.net.proxy import check_proxy_reachable
from proton_wg.options import Options
from proton_wg.provisioning import provision_configs
from proton_wg.servers.listing import list_servers, save_server_list
from proton_wg.servers.ports import get_allowed_udp_ports, resolve_default_port
from proton_wg.servers.selection import get_servers, resolve_server_policy
from proton_wg.ui import ui

logger = logging.getLogger(__name__)


async def run(options: Options) -> int:
    """Sign in, pick the servers, then list them (--no-certs) or create their configs. Returns the exit code."""
    # a proxy that does not answer is reported at once, in plain words, before anything else is tried
    if (options.proxy):
        await check_proxy_reachable(options.proxy)

    # --forget only forgets: no login prompt, no pings, no configs
    if (options.forget):
        return await forget_login(options)

    # session-scoped configs only stay active while the session does, so do not log out
    if (options.session):
        options.no_logout = True

    # an unfinished job? ask before logging in
    job = None
    if (options.limit != 0 and not options.no_certs):
        job = offer_resume(options)

    exit_code = 0
    session = await login(options)
    try:
        # --limit 0 means do not create any configs: just log in and out (unless --no-logout is set)
        if (options.limit != 0):
            logger.info("Provision configs")
            policy = resolve_server_policy(session, options)
            resolve_default_port(session.client_config, options)
            allowed_udp_ports = get_allowed_udp_ports(session.client_config)

            if (job is not None):
                servers = servers_from_job(session, job)
                exit_code = await provision_configs(session, servers, options, allowed_udp_ports, job)
            else:
                servers = await get_servers(session, options, policy)
                if (not servers):
                    ui.say("servers: no server matched your filters (country, type, feature, threshold) and reachability test. "
                           "Nothing to do. Try other values, or --no-ping if your network blocks the tests.")
                    return 0
                save_server_list(servers, options, policy)  # on every run, also with --no-certs

                if (options.no_certs):
                    list_servers(servers, options, policy)
                else:
                    exit_code = await provision_configs(session, servers, options, allowed_udp_ports)
                    if (exit_code == 0):
                        save_server_list(servers, options, policy)  # again: the UDP test may have changed ports and scores
    except Exception as e:
        ui.reset()
        problem = explain(e)
        ui.error(problem.message, problem.hint)
        logger.debug(traceback.format_exc())
        if (job_path(options).is_file()):
            ui.say(f"job: stopped before finishing. Run again to continue it ({job_path(options)})")
        exit_code = 2
    finally:
        # Never sign out a login that is stored in Proton's own store: the Proton VPN app shares it.
        # Only a private --no-remember session is signed out (and only when --nologout was not given).
        if (not options.no_logout and not options.session_is_shared):
            try:
                await logout(session)
            except Exception as e:
                ui.say(f"logout: could not sign out ({explain(e).message})")

    return exit_code
