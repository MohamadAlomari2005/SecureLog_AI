"""Module entry point so `python -m securelog` works directly."""

import sys
from securelog.cli import main

if __name__ == "__main__":
    sys.exit(main())
