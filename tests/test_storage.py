import sqlite3

import pytest

from memory_analyzer.sdk.query.reader import ResultReader
from memory_analyzer.sdk.util import SDKError, pointer


def test_database_version_rejected(bundle):
    with sqlite3.connect(bundle.output_dir / "analysis.db") as conn:
        conn.execute("PRAGMA user_version=99")
    with pytest.raises(SDKError, match="버전"):
        ResultReader(bundle.output_dir)


def test_readonly_database(bundle):
    with ResultReader(bundle.output_dir) as reader, pytest.raises(sqlite3.OperationalError):
        reader.conn.execute("DELETE FROM processes")


def test_rfc6901_escape_is_exact():
    value = {"a/b": {"~k": [11, 22]}}
    assert pointer(value, "/a~1b/~0k/1") == 22
    with pytest.raises(SDKError):
        pointer(value, "/a~1b/~0k/01")
    with pytest.raises(SDKError):
        pointer(value, "/a~2b")
