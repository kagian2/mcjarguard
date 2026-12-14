"""Double-click to open the MCJarGuard GUI."""
import multiprocessing
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

if __name__ == "__main__":
    multiprocessing.freeze_support()
    from mcjarguard.gui import run
    run()
