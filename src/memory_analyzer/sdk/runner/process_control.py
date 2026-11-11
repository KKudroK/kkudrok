"""Own child lifetimes, including descendants started by an analyzer."""

import os
import signal
import subprocess
import time

from ..util import SDKError, atomic_json


def spawn(command, *, owner_ready, **kwargs):
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW
    else:
        kwargs["start_new_session"] = True
    process = subprocess.Popen(command, **kwargs)
    if os.name == "nt":
        from .windows_job import WindowsJob

        try:
            process._analyzer_job = WindowsJob(process.pid)
        except BaseException:
            process.kill()
            process.wait()
            raise
    try:
        atomic_json(owner_ready, {"pid": process.pid})
    except BaseException:
        stop(process)
        raise
    return process


def await_owner(ready_path):
    """Workers import plugins only after the parent owns their process tree."""
    while not ready_path.is_file():
        time.sleep(0.01)


def stop(process):
    if os.name == "nt":
        process._analyzer_job.close()
    else:
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        if os.name == "nt":
            process.kill()
        else:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        process.wait()
    if os.name != "nt":
        # The root may exit before a descendant that ignores SIGTERM. Always
        # clear the remaining group, even when waiting for the root succeeded.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def wait(process, memory, timeout, poll=None):
    deadline = None if timeout is None else time.monotonic() + timeout
    try:
        while process.poll() is None:
            if memory.cancel_event.is_set():
                raise SDKError("cancelled", "Analysis cancelled")
            if deadline is not None and time.monotonic() >= deadline:
                raise SDKError("engine_timeout", "Analyzer exceeded its time limit")
            if poll is not None:
                poll()
            time.sleep(0.05)
        return process.returncode
    finally:
        # Also close children after a worker crashes or forgets to stop them.
        stop(process)
