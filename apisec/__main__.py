"""Entry point: `python -m apisec ...` dispatches to apisec.cli."""
import sys

from apisec.cli import main

if __name__ == "__main__":
    sys.exit(main())
