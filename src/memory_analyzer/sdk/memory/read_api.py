import threading
from dataclasses import replace

from ..contracts import KernelTranslationConfig, MissingExtent, ReadRequest, ReadResponse
from ..util import SDKError
from .core_reader import CoreMemoryReader
from .kernel_translator import KernelTranslator, TranslationError
from .lime_reader import LimeMemoryReader


class MemoryRouter:
    """One bounded public read API; legacy engines share its underlying readers."""

    MAX_READ_BYTES = 16 * 1024 * 1024

    def __init__(self, context, dump_case, entries):
        self.context = context
        self.core = CoreMemoryReader(entries)
        self.lime = LimeMemoryReader(dump_case)
        self.translator = KernelTranslator(self.lime.sparse_lime)
        self.kernel_loader = None
        self.cancel_event = threading.Event()
        self.report_progress = lambda **event: None

    def ensure_kernel_translation(self):
        if self.translator.config is None and self.kernel_loader is not None:
            config = self.kernel_loader()
            if config is not None:
                self.configure_kernel_translation(config)

    def prepare_kernel(self, cache_dir=None):
        from kernel_analyzer.relations.kernel_io import Cache, Layout, Reader, RelationLayout, bootstrap, file_identity

        cache = Cache(cache_dir)
        layout, _ = Layout.load(self.context.isf_path, cache)
        base, _ = bootstrap(
            self.lime.sparse_lime,
            layout,
            cache,
            {"dump": file_identity(self.context.lime_path), "isf": file_identity(self.context.isf_path)},
        )
        extended, _ = RelationLayout.load(self.context.isf_path, cache)
        reader = Reader(base, extended)
        config = KernelTranslationConfig(
            base.init_physical,
            base.phys_base,
            base.direct_base,
            reader.direct_end,
            reader.image_end,
            base.slide,
            reader.root,
            reader.levels,
        )
        self.configure_kernel_translation(config)
        return config

    def configure_kernel_translation(self, config):
        self.translator.configure(config)

    def read(self, request):
        if (
            type(request.address) is not int
            or type(request.length) is not int
            or not 0 <= request.address < 2**64
            or not 0 <= request.length <= self.MAX_READ_BYTES
            or request.address + request.length > 2**64
        ):
            raise SDKError(
                "invalid_read_range", f"주소·길이가 잘못됐습니다. 한 번에 {self.MAX_READ_BYTES}바이트까지 읽습니다."
            )
        if request.address_space == "process_virtual":
            if request.input_id not in self.core.entries:
                raise SDKError("unknown_core_input", "등록하지 않은 Core 입력입니다.")
            return self.core.read(request)
        if request.input_id != self.context.kernel_input_id:
            raise SDKError("wrong_address_space", "커널 주소 공간에는 LiME 입력을 지정하세요.")
        if request.address_space == "physical":
            return self.lime.read(request)
        if request.address_space not in ("kernel_virtual", "user_virtual_via_kernel"):
            raise SDKError("unknown_address_space", "지원하지 않는 주소 공간입니다.")
        self.ensure_kernel_translation()
        extents, missing = [], []
        cursor, end = request.address, request.address + request.length
        while cursor < end:
            take = min(4096 - (cursor & 4095), end - cursor)
            try:
                pa, method = self.translator.translate(
                    cursor, user=request.address_space == "user_virtual_via_kernel", pgd=request.mm_pgd_physical
                )
                result = self.lime.read(ReadRequest(request.input_id, "physical", pa, take))
                extents.extend(
                    replace(e, address=cursor + e.address - pa, translation_method=method) for e in result.extents
                )
                missing.extend(replace(e, address=cursor + e.address - pa) for e in result.missing)
            except TranslationError as exc:
                missing.append(MissingExtent(cursor, take, exc.code, str(exc)))
            cursor += take
        status = "partial" if extents and missing else "missing" if missing else "complete"
        return ReadResponse(request, status, tuple(extents), tuple(missing), "kerneldump_lime")

    def query_ranges(self, input_id):
        if input_id == self.context.kernel_input_id:
            return self.lime.query_physical_ranges()
        if input_id not in self.core.entries:
            raise SDKError("unknown_input", "등록하지 않은 입력입니다.")
        return self.core.list_segments(input_id)

    def close(self):
        self.lime.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
