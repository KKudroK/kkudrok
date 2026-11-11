import struct
from dataclasses import replace

import pytest

from memory_analyzer.sdk.contracts import KernelTranslationConfig, ReadRequest
from memory_analyzer.sdk.ingest.context import build_target_context
from memory_analyzer.sdk.memory.kernel_translator import KernelTranslator, TranslationError
from memory_analyzer.sdk.memory.physical_io import MissingBytes
from memory_analyzer.sdk.memory.read_api import MemoryRouter
from memory_analyzer.sdk.util import SDKError


@pytest.fixture
def memory(inputs):
    c, case, entries = build_target_context(inputs)
    try:
        with MemoryRouter(c, case, entries) as m:
            yield m
    finally:
        case.close()


def test_core_gaps_are_not_zero_filled(memory):
    r = memory.read(ReadRequest("core:42:7", "process_virtual", 0x1000, 0x2004))
    assert [e.data for e in r.extents] == [b"ABCD", b"WXYZ"]
    assert {m.reason for m in r.missing} == {"excluded_by_poddump_coverage", "not_in_core_pt_load"}
    assert sum(e.length for e in r.extents) + sum(m.length for m in r.missing) == 0x2004


def test_physical_holes_preserve_ledger_reason(memory):
    r = memory.read(ReadRequest("lime:primary", "physical", 4090, 4108))
    assert r.status == "partial" and r.extents[0].source_file_offset == 4122
    assert [e.detail for e in r.missing] == ["policy_excluded", "outside_recorded_ram"]


@pytest.mark.parametrize(
    "address,length", [(-1, 1), (2**64, 1), (2**64 - 1, 2), (0, -1), (0, 16 * 1024 * 1024 + 1), (True, 1)]
)
def test_read_bounds(memory, address, length):
    with pytest.raises(SDKError):
        memory.read(ReadRequest("lime:primary", "physical", address, length))


def test_unconfigured_translation_is_explicit(memory):
    r = memory.read(ReadRequest("lime:primary", "kernel_virtual", 0xFFFFFFFF81000000, 8))
    assert r.status == "missing" and r.missing[0].reason == "translator_not_configured"


class Tables:
    def __init__(self):
        self.pages = {}

    def read(self, pa, size):
        if pa not in self.pages:
            raise MissingBytes("table not collected")
        return self.pages[pa]

    def entry(self, pa, index, value):
        page = bytearray(self.pages.get(pa, bytes(4096)))
        struct.pack_into("<Q", page, index * 8, value)
        self.pages[pa] = bytes(page)


def translator():
    t = Tables()
    tr = KernelTranslator(t)
    tr.configure(
        KernelTranslationConfig(0, -0x200000, 0xFFFF888000000000, 0xFFFF888000100000, 0xFFFFFFFF82000000, 0, 0x1000, 4)
    )
    return t, tr


def test_four_level_and_huge_pages():
    t, tr = translator()
    for pa, value in ((0x1000, 0x2001), (0x2000, 0x3001), (0x3000, 0x4001)):
        t.entry(pa, 0, value)
    t.entry(0x4000, 1, 0x9001)
    assert tr.translate(0x1234, user=True, pgd=0x1000) == (0x9234, "page_table")
    t, tr = translator()
    t.entry(0x1000, 0, 0x2001)
    t.entry(0x2000, 0, 0x40000081)
    assert tr.translate(0x1234, user=True, pgd=0x1000) == (0x40001234, "page_table")


def test_five_level_and_missing_pte():
    t, tr = translator()
    tr.configure(replace(tr.config, pgtable_levels=5))
    for pa, value in ((0x1000, 0x2001), (0x2000, 0x3001), (0x3000, 0x4001), (0x4000, 0x5001)):
        t.entry(pa, 0, value)
    t.entry(0x5000, 0, 0x9001)
    assert tr.translate(7, user=True, pgd=0x1000)[0] == 0x9007
    with pytest.raises(TranslationError) as exc:
        tr.translate(0x1000, user=True, pgd=0x1000)
    assert exc.value.code == "page_not_present"


def test_missing_table_is_not_nonpresent_page():
    _, tr = translator()
    with pytest.raises(TranslationError) as exc:
        tr.translate(0, user=True, pgd=0x1000)
    assert exc.value.code == "page_table_not_collected"


def test_signed_phys_base_and_noncanonical():
    _, tr = translator()
    assert tr.translate(0xFFFFFFFF81000000) == (0xE00000, "kernel_image")
    with pytest.raises(TranslationError):
        tr.translate(0x0000800000000000, user=True, pgd=0x1000)


def test_legacy_engines_use_shared_backends():
    from kernel_analyzer.common.core_reader import ParsedCore
    from kernel_analyzer.relations.kernel_io import SparseLime
    from memory_analyzer.sdk.memory.elf_backend import ParsedCore as SharedCore
    from memory_analyzer.sdk.memory.physical_io import SparseLime as Shared

    assert SparseLime is Shared and ParsedCore is SharedCore
