"""Reuse one decoded ISF inside an analysis; return independent compiled layouts."""

from contextlib import contextmanager
from contextvars import ContextVar
from copy import deepcopy
import gzip
import json
import lzma
from pathlib import Path
import threading

_decoded = ContextVar('decoded_isf', default=None)
_global_lock = threading.RLock()
_global_isf_cache: dict[tuple, dict] = {}


@contextmanager
def isf_scope():
    state = {}
    token = _decoded.set(state)
    try:
        yield
    finally:
        state.clear()
        _decoded.reset(token)


def _identity(path):
    stat = path.stat()
    return (str(path), stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns)


def _read(path):
    opener = gzip.open if path.suffix == '.gz' else lzma.open if path.suffix == '.xz' else open
    with opener(path, 'rb') as stream:
        return json.load(stream)


def compile_isf(path, compiler):
    """Call a read-only internal compiler, detaching its result from shared input.

    No persistent cache or skipped integrity checks. Only the most recently used
    files are retained; full input hash validation remains the caller's job.
    """
    path = Path(path).resolve(strict=True)
    identity = _identity(path)
    state = _decoded.get()
    if state is not None:
        if state.get('identity') != identity:
            state.clear()
            raw = _read(path)
            if _identity(path) != identity:
                raise OSError('ISF changed while decoding')
            state.update(identity=identity, raw=raw)
        raw = state['raw']
    else:
        with _global_lock:
            raw = _global_isf_cache.get(identity)
        if raw is None:
            raw = _read(path)
            if _identity(path) != identity:
                raise OSError('ISF changed while decoding')
            with _global_lock:
                if len(_global_isf_cache) >= 2:
                    oldest = next(iter(_global_isf_cache))
                    _global_isf_cache.pop(oldest, None)
                _global_isf_cache[identity] = raw
    result = compiler(raw)
    if _identity(path) != identity:
        if state is not None:
            state.clear()
        else:
            with _global_lock:
                _global_isf_cache.pop(identity, None)
        raise OSError('ISF changed while compiling')
    # Compilers can retain small enum/type dictionaries from raw. A caller
    # modifying its layout must not modify another capability's source data.
    return deepcopy(result)
