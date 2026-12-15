"""Double-click to open the MCJarGuard GUI.

    MCJarGuard.pyw [files or folders]   open the app and scan them (used by the Explorer right-click menu)
    MCJarGuard.pyw watch                background protection (tray icon)
    MCJarGuard.pyw prelaunch [folder]   launcher pre-launch check (exit code 1 cancels the launch)
"""
import multiprocessing
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

if __name__ == "__main__":
    multiprocessing.freeze_support()
    args = sys.argv[1:]
    if args[:1] == ["watch"]:
        from mcjarguard.watcher import run as watch
        sys.exit(watch())
    if args[:1] == ["prelaunch"]:
        from mcjarguard.prelaunch import run as prelaunch
        sys.exit(prelaunch(args[1:]))
    from mcjarguard.gui import run
    run(args)
