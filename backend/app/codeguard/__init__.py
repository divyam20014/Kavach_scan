"""Kavach CodeGuard: a proprietary, read-only static analysis library.

Nothing here executes repository code, spawns a process, or touches the network. The only I/O is
reading files under the scan root (symlinks are never followed). Persistence and job control live
in `runner.py`, which uses the existing job system and storage layer.
"""

ENGINE_VERSION = "0.1.0"
