"""Publish complete text without replacing an input or an earlier result."""
import os
from pathlib import Path
import tempfile


def write_text_new(path, text):
    path = Path(path)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', newline='\n',
                                         dir=path.parent, prefix='.analysis-', delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        # Same-filesystem hard-link publication is atomic and refuses any existing name,
        # including a symlink. Never use replace(), even after an existence check.
        os.link(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
