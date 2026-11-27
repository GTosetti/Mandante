"""Entry point for ``python -m mandante``, which hook registrations use.

Claude Code runs hooks in the session's working directory, and ``python -m`` puts that
directory first on ``sys.path``: a ``json.py`` or ``secrets.py`` in the workspace would then
be imported by the sensor instead of the standard library, run with the user's privileges
outside the agent's sandbox, and control the hook's stdout and exit code. The registration
therefore uses ``python -I -m mandante hook``. For a copy of the older command without
``-I``, the working-directory entry is removed here, before anything that could be shadowed is
imported (``mandante/__init__.py`` imports nothing). Only ``-I`` also protects against a
``mandante/`` package in the working directory, which is found before this file runs.
"""

import os
import sys

if not sys.flags.safe_path and sys.path:
    _first = os.path.normcase(os.path.abspath(sys.path[0] or os.curdir))
    if _first == os.path.normcase(os.getcwd()):
        del sys.path[0]

from mandante.cli import main  # noqa: E402 - must follow the sys.path repair above

raise SystemExit(main())
