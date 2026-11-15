"""Select page-cache metadata from actual ISF fields, including vendor backports."""
from kernel_analyzer.common.capture import require


class PageLayout:
    def __init__(self, types):
        self.types = types
        self.kind = 'folio' if 'folio' in types.data['user_types'] else 'page'
        self.page_size = types.data['user_types']['page']['size']
        require(self.page_size == 64, 'Unsupported struct page size')
        self.offsets = {}
        for name, width in (('flags', 8), ('mapping', 8), ('index', 8), ('_refcount', 4)):
            offset, spec = types.field(self.kind, name)
            require(types.size(spec) == width and offset + width <= self.page_size,
                    'Unsupported page metadata layout: ' + name)
            self.offsets[name] = offset
        self.count_member = None
        if self.kind == 'folio':
            for member in ('_nr_pages', '_folio_nr_pages'):
                try:
                    _, spec = types.field(self.kind, member)
                except KeyError:
                    continue
                require(types.size(spec) in (4, 8), 'Unsupported folio page count width')
                self.count_member = member
                break

    def page_count(self, b, pointer, large, evidence):
        if not large:
            return 1, []
        obj = b.obj(self.kind, pointer)
        if self.kind == 'folio':
            require(self.count_member is not None, 'No reviewed folio page count field')
            field = getattr(obj, self.count_member)
            pages, refs = int(field), [evidence(field)]
        else:
            # Legacy compound_order is in the first tail page, not the head.
            tail = b.obj('page', pointer + self.page_size)
            head = tail.compound_head
            require(int(head) & 1 and b.norm(int(head) - 1) == b.norm(pointer),
                    'Compound tail does not refer to the head page')
            order = tail.compound_order
            require(1 <= int(order) <= 18, 'Invalid compound page order')
            pages, refs = 1 << int(order), [evidence(head), evidence(order)]
        require(2 <= pages <= 262144 and pages & (pages - 1) == 0,
                'Invalid compound/folio page count')
        return pages, refs
