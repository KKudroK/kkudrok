from ..contracts import QueryFilter
from .reader import query


def query_goroutines(output_dir, target_id=None, status=None, goid=None, include_stack=False):
    return query(
        QueryFilter(
            output_dir,
            "goroutines",
            target_id=target_id,
            goroutine_status=status,
            goid=goid,
            include_raw_detail=include_stack,
        )
    )
