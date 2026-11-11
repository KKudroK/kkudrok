"""Stable public SDK: structured data in, structured data out."""

from .contracts import AnalysisRequest, AnalysisResult, QueryFilter, QueryResult, ReadRequest, ReadResponse
from .engine_contracts import Capability, CapturedBlob, EvidenceRecord, ResultBatch


def analyze(request, **kwargs):
    from .runner.pipeline import analyze as implementation

    return implementation(request, **kwargs)


def read_memory(output_dir, request):
    from .memory.saved_read import read_memory as implementation

    return implementation(output_dir, request)


def save_file(output_dir, file_id, destination, **kwargs):
    from .recovery import save_file as implementation

    return implementation(output_dir, file_id, destination, **kwargs)


from .query.reader import get_run_status, query

__all__ = [
    "AnalysisRequest",
    "AnalysisResult",
    "Capability",
    "CapturedBlob",
    "EvidenceRecord",
    "QueryFilter",
    "QueryResult",
    "ReadRequest",
    "ReadResponse",
    "ResultBatch",
    "analyze",
    "get_run_status",
    "query",
    "read_memory",
    "save_file",
]
