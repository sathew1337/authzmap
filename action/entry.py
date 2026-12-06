"""Started by action.yml with `python -I`, so that neither the working directory (the
repository being scanned) nor PYTHONPATH can put modules in front of the standard library."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

from authzmap.gha import main  # noqa: E402

raise SystemExit(main())
