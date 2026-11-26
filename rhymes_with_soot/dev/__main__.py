"""CLI entry point: ``python -m rhymes_with_soot.dev <command> <site>``.

Commands:

    init <site>                 Scaffold sites/<site>/ + generate dev env + dev user
    run <site> [--port N]       Start the dev server (default: the site's
                                port, from sites/<site>/dev/server.port)
    start <site> [--port N]     Alias for run
    restart <site> [--port N]   Stop (if running) and start the dev server
    stop <site>                 Stop the dev server
    status <site>               Show whether the dev server is running

run/start/restart also accept ``--host IP`` (default 0.0.0.0, all
interfaces, so other devices on the network can reach the server); use
``--host 127.0.0.1`` to keep the server local-only.

run/start/restart/stop/status also accept ``--path SITE_ROOT``: the external
site repo where the site's package dir and its ``.venv`` live.
"""
import argparse
import sys

from rhymes_with_soot.dev.runner import (
    DEFAULT_HOST, RunnerError, lan_ip, read_pid, remembered_port, restart,
    start, status_url, stop,
)
from rhymes_with_soot.dev.scaffold import ScaffoldError, init_site


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="python -m rhymes_with_soot.dev",
        description=(
            "Development harness for rhymes_with_soot sites.\n\n"
            "Browser verification: drive the dev server with the Python "
            "`playwright` package from the project .venv, launching the "
            "SYSTEM Firefox (p.firefox.launch(headless=True)). "
            "Run scripts with `.venv/bin/python`."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="scaffold a new site + dev environment")
    p_init.add_argument("site", help="site package name (e.g. my_site)")

    for cmd in ("run", "start", "restart"):
        p = sub.add_parser(cmd, help=f"{cmd} the site's dev server")
        p.add_argument("site")
        p.add_argument("--port", type=int, default=None,
                       help="listen port (default: the site's port, "
                            "sites/<site>/dev/server.port)")
        p.add_argument("--host", default=DEFAULT_HOST,
                       help="listen address (default 0.0.0.0, all "
                            "interfaces); use 127.0.0.1 to keep it local")
        p.add_argument("--path", default=None,
                       help="external site root (the repo holding the site's "
                            "package dir and its .venv)")

    for cmd in ("stop", "status"):
        p = sub.add_parser(cmd, help=f"{cmd} the site's dev server")
        p.add_argument("site")
        p.add_argument("--path", default=None,
                       help="external site root (the repo holding the site's "
                            "package dir and its .venv)")

    args = parser.parse_args(argv)

    try:
        if args.command == "init":
            _cmd_init(args.site)
        elif args.command in ("run", "start"):
            _cmd_run(args.site, args.port, args.host, args.path)
        elif args.command == "restart":
            _cmd_restart(args.site, args.port, args.host, args.path)
        elif args.command == "stop":
            _cmd_stop(args.site, args.path)
        elif args.command == "status":
            _cmd_status(args.site, args.path)
    except (RunnerError, ScaffoldError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


def _cmd_init(name):
    details = init_site(name)
    if details["scaffolded"]:
        print(f"Initialized sites/{name}/ from site_template/")
    else:
        print(f"Dev environment for existing site {name}/")
    print(f"  dev env:   {details['env_file']}")
    print(f"  dev state: {details['dev_dir']}/")
    print(f"  dev port:  {details['port']}")
    print(f"  dev user:  {details['username']} / {details['password']}")
    print()
    print(f"Start it with:  python -m rhymes_with_soot.dev run {name}")


def _lan_notice(port, host):
    if host in ("0.0.0.0", "::"):
        ip = lan_ip()
        if ip:
            print(f"  listening on all interfaces; other devices can reach "
                  f"it at http://{ip}:{port}")


def _cmd_run(name, port, host, site_root=None):
    pid, port = start(name, port, host, site_root=site_root)
    print(f"{name} running (pid {pid}) at {status_url(port, host)}")
    _lan_notice(port, host)


def _cmd_restart(name, port, host, site_root=None):
    pid, port = restart(name, port, host, site_root=site_root)
    print(f"{name} restarted (pid {pid}) at {status_url(port, host)}")
    _lan_notice(port, host)


def _cmd_stop(name, site_root=None):
    pid = stop(name, site_root=site_root)
    if pid is None:
        print(f"{name} is not running")
    else:
        print(f"{name} stopped (pid {pid})")


def _cmd_status(name, site_root=None):
    pid = read_pid(name, site_root=site_root)
    if pid is None:
        print(f"{name}: stopped")
    else:
        port = remembered_port(name, site_root=site_root) or "?"
        print(f"{name}: running (pid {pid}) on port {port}")


if __name__ == "__main__":
    sys.exit(main())
