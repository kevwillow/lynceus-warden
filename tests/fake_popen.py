"""``subprocess.Popen`` answered by a ``subprocess.run`` stand-in.

``bootstrap_kismet._gpg`` starts gpg with ``Popen``, so that it has a process
to kill on a signal. The rest of the module uses ``run``; tests that fake that
use this to have one stand-in answer both.
"""

from __future__ import annotations


def popen_over(run):
    class _Process:
        def __init__(self, cmd, **_kwargs) -> None:
            self.args = cmd
            self.returncode = None

        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return False

        def communicate(self, data=None, timeout=None):
            done = run(self.args, input=data)
            self.returncode = done.returncode
            return done.stdout, done.stderr

        def kill(self) -> None:
            pass

    return _Process
