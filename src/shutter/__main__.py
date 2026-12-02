"""``python -m shutter ...`` is the same as the ``shutter`` command."""

import sys

from .cli import main

sys.exit(main())
