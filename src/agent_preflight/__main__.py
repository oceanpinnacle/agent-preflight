"""Allow running as ``python -m agent_preflight``."""

import sys

from agent_preflight.cli import main

sys.exit(main())
