"""Explicit x86-64 translation; missing physical bytes never cause a fallback."""

from ..util import SDKError
from .physical_io import MissingBytes

IMAGE_BASE = 0xFFFFFFFF80000000
MASK = 0x000FFFFFFFFFF000


class TranslationError(SDKError):
    pass


class KernelTranslator:
    def __init__(self, physical):
        self.physical = physical
        self.config = None
        self.tables = {}

    def configure(self, config):
        if (
            config.pgtable_levels not in (4, 5)
            or not 0 <= config.direct_base < config.direct_end <= 2**64
            or not IMAGE_BASE < config.image_end <= 2**64
            or config.root_pgt_physical is not None
            and (config.root_pgt_physical < 0 or config.root_pgt_physical & 4095)
        ):
            raise SDKError("invalid_translation_config", "커널 주소 변환 설정이 잘못됐습니다.")
        self.config = config
        self.tables.clear()

    def translate(self, address, *, user=False, pgd=None):
        c = self.config
        if c is None:
            raise TranslationError("translator_not_configured", "커널 준비가 아직 끝나지 않았습니다.")
        width = 57 if c.pgtable_levels == 5 else 48
        sign = (address >> (width - 1)) & 1
        upper = address >> width
        if upper != ((1 << (64 - width)) - 1 if sign else 0):
            raise TranslationError("invalid_virtual_address", "정규 x86-64 주소가 아닙니다.")
        if user:
            if sign or pgd is None or type(pgd) is not int or pgd < 0 or pgd >= 2**52 or pgd & 4095:
                raise TranslationError("invalid_page_table_root", "정렬된 사용자 페이지 표 물리 주소가 필요합니다.")
            root = pgd
        else:
            if c.direct_base <= address < c.direct_end:
                return address - c.direct_base, "direct_map"
            if IMAGE_BASE <= address < c.image_end:
                pa = address - IMAGE_BASE + c.phys_base
                if pa < 0:
                    raise TranslationError("invalid_physical_address", "계산한 물리 주소가 음수입니다.")
                return pa, "kernel_image"
            root = c.root_pgt_physical
        if root is None:
            raise TranslationError("translator_not_configured", "페이지 표 시작 주소가 없습니다.")
        table = root
        for shift in ([48] if c.pgtable_levels == 5 else []) + [39, 30, 21, 12]:
            try:
                if table not in self.tables:
                    if len(self.tables) >= 8192:
                        self.tables.clear()
                    self.tables[table] = self.physical.read(table, 4096)
                entry = int.from_bytes(
                    self.tables[table][((address >> shift) & 511) * 8 : ((address >> shift) & 511) * 8 + 8], "little"
                )
            except MissingBytes as exc:
                raise TranslationError("page_table_not_collected", str(exc)) from exc
            if not entry & 1:
                raise TranslationError("page_not_present", f"페이지 표 단계 {shift}: Present=0")
            if entry & 128 and shift > 30:
                raise TranslationError("invalid_page_table_entry", "상위 페이지 표에 잘못된 큰 페이지 표시가 있습니다.")
            if shift in (30, 21) and entry & 128:
                # Bit 12 is PAT for huge pages; bits 13..shift-1 are reserved.
                if entry & (((1 << shift) - 1) & ~((1 << 13) - 1)):
                    raise TranslationError("invalid_page_table_entry", "큰 페이지의 예약 비트가 설정됐습니다.")
                return (entry & MASK & ~((1 << shift) - 1)) + (address & ((1 << shift) - 1)), "page_table"
            table = entry & MASK
        return table + (address & 4095), "page_table"
