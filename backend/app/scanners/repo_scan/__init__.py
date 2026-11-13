"""Repository Security Scanner -- three custom, pure-Python engines (secrets, SAST,
dependency CVEs; see secrets_scanner.py, sast_scanner.py, dependency_scanner.py). The only
subprocess this package still uses is `git`, for the optional clone-from-URL feature
(git_clone.py/git_credentials.py/git_ssrf_guard.py). Nothing in this package writes a
file, creates a directory, or runs a process itself outside that -- see
tests/test_static_guards.py::test_no_file_io_outside_storage.
"""
