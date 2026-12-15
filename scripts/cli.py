"""Command-line launcher used by the plugin's skill.

Runs the agent-preflight command line straight from the plugin directory, so
plugin users do not need to install the Python package. Started with
``python -I`` (isolated mode) so environment variables and user site-packages
cannot inject code.
"""

import os
import sys

if sys.version_info < (3, 10):
    sys.stderr.write("agent-preflight: Python 3.10+ is required\n")
    sys.exit(2)

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(_ROOT, "src"))

from agent_preflight.cli import main  # noqa: E402

sys.exit(main())
