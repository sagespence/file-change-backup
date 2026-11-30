"""Console entry point for file-change-backup. The script's hyphenated name cannot be
imported, so this loads file-change-backup.py from beside itself and runs its main().
Input: command line arguments. Output: process exit code."""
import importlib.util
import os
import sys


def main() -> int:
    """Load file-change-backup.py and run its main(). Output: its exit code."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "file-change-backup.py")
    spec = importlib.util.spec_from_file_location("file_change_backup", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules["file_change_backup"] = module
    spec.loader.exec_module(module)
    return module.main(sys.argv[1:])


if __name__ == "__main__":
    sys.exit(main())
