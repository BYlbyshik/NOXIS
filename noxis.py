from __future__ import annotations

import argparse
import webbrowser

from noxis_core.server import run_noxis


def main() -> int:
    parser = argparse.ArgumentParser(description="NØXIS unified data/security console")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8090)
    parser.add_argument("--pin", default="")
    parser.add_argument("--lan", action="store_true", help="Bind to 0.0.0.0 for trusted LAN access")
    ns = parser.parse_args()
    host = "0.0.0.0" if ns.lan else ns.host
    run_noxis(host=host, port=ns.port, pin=ns.pin or None)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
