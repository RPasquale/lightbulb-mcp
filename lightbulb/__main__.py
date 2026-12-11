"""Run the Lightbulb CLI via ``python -m lightbulb``.

Windows Smart App Control blocks the unsigned ``lightbulb.exe`` stub that pip
generates, so this has to stay equivalent to the ``lightbulb`` console script.
The MCP server's module entry point is ``lightbulb.mcp_launcher``.
"""

import sys

from lightbulb.cli import main

if __name__ == "__main__":
    sys.exit(main())
