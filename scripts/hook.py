"""Hook launcher used by the Claude Code plugin.

Runs agent-preflight straight from the plugin directory, so the plugin works
without installing the Python package. Started with ``python -I`` (isolated
mode) so environment variables and user site-packages cannot inject code.
"""

import os
import sys

if sys.version_info < (3, 10):
    sys.stderr.write("agent-preflight: Python 3.10+ is required; hook skipped\n")
    sys.exit(0)  # fail open

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(_ROOT, "src"))

from agent_preflight.hook import run  # noqa: E402

sys.exit(run())
