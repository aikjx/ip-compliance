"""Launch the packaged MCP server from any working directory."""

import sys

from ipguard.__main__ import cli


if __name__ == "__main__":
    sys.argv.insert(1, "mcp")
    sys.exit(cli())
