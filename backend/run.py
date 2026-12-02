"""Entry point used by `python backend/run.py`, systemd, and the PyInstaller bundle."""
import multiprocessing
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

if __name__ == "__main__":
    multiprocessing.freeze_support()
    from app.main import cli
    cli()
