"""Thin entry point. Lets you run the tool without installing it: `python run.py ...`."""
from src.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
