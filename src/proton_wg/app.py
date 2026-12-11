"""Top level flow of one run."""

from __future__ import annotations

import logging
import traceback

from proton_wg.auth.session import forget_login, login, logout, save_login
from proton_wg.jobs import job_path, offer_resume, servers_from_job
from proton_wg.options import Options
from proton_wg.provisioning import provision_configs
from proton_wg.servers.listing import list_servers
from proton_wg.servers.ports import get_allowed_udp_ports, resolve_default_port
from proton_wg.servers.selection import get_servers, resolve_server_policy
from proton_wg.ui import ui

logger = logging.getLogger(__name__)


async def run(options: Options) -> int:
    """Sign in, pick the servers, then list them (-l) or create their configs. Returns the exit code."""
    # --forget only forgets: no login prompt, no pings, no configs
    if (options.forget):
        return await forget_login(options)

    # session-scoped configs only stay active while the session does, so do not log out
    if (options.session):
        options.no_logout = True

    # an unfinished job? ask before logging in
    job = None
    if (options.limit != 0 and not options.list_only):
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

                if (options.list_only):
                    list_servers(servers, options, policy)
                else:
                    exit_code = await provision_configs(session, servers, options, allowed_udp_ports)
    except Exception as e:
        ui.reset()
        logger.error(f"exception: {e}")
        logger.error(traceback.format_exc())
        if (job_path(options).is_file()):
            ui.say(f"job: stopped before finishing. Run again to continue it ({job_path(options)})")
        exit_code = 2
    finally:
        if (not options.no_logout):
            await logout(session)
        else:
            save_login(session, options)  # tokens may have been refreshed during the run

    return exit_code
