"""Entry point: stdio only, no network port is ever opened."""

import logging
import sys

from .safe_yaml import ConfigError
from .server import build_server


def main() -> None:
    # stdout carries the MCP protocol, so logs must go to stderr.
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING)
    try:
        server = build_server()
    except ConfigError as exc:
        sys.exit("THREAT_INTEL_CONFIG_FILE: " + "; ".join(exc.errors))
    server.run("stdio")


if __name__ == "__main__":
    main()
