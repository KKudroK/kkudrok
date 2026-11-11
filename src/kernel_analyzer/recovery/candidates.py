"""Export tentative bytes from already-discovered inode/XArray references.

Folio validation failures are retained prominently.  A full-sized candidate
is not called a recovered original without separate corroboration.
"""
from kernel_analyzer.common.capture import require


def tree_extent(folio, inode, evidence, layout):
    """Infer the referenced extent from XArray slots, not mutable folio metadata.

    This preserves a stale tree's extent; it does not validate the present owner
    or contents of the referenced physical pages.
    """
    if folio["tree_evidence"] == inode["mapping_evidence"]:
        require(folio["tree_index"] == 0, "Direct XArray entry has nonzero index")
        return {"pages": 1, "basis": "direct_xarray_entry", "evidence": folio["tree_evidence"]}
    proof = evidence[folio["tree_evidence"]]
    raw = bytes.fromhex(proof["raw_hex"])
    require(len(raw) >= layout["slots"] + 64 * 8, "Truncated XArray node")
    shift = raw[layout["shift"]]
    require(shift % 6 == 0 and shift <= 24, "Unsupported XArray extent shift")
    slots = [int.from_bytes(raw[layout["slots"] + i * 8:layout["slots"] + (i + 1) * 8], "little")
             for i in range(64)]
    head = (folio["tree_index"] >> shift) & 63
    pointer = int(folio["folio"], 16)
    mask = (1 << 48) - 1
    require(pointer != 0 and pointer & 3 == 0, "Non-folio XArray entry")
    require(slots[head] & mask == pointer & mask, "XArray pointer/index mismatch")
    require(sum((s & mask) == (pointer & mask) for s in slots) == 1, "Duplicate folio pointer")
    marker = (head << 2) | 2
    siblings = [i for i, entry in enumerate(slots) if entry == marker]
    count = 1 + len(siblings)
    require(siblings == list(range(head + 1, head + count)), "Noncontiguous XArray siblings")
    require(count & (count - 1) == 0 and head % count == 0, "Unaligned or non-power-of-two XArray extent")
    pages = count << shift
    require(folio["tree_index"] % pages == 0, "File index is not extent-aligned")
    return {"pages": pages, "basis": "xarray_node_and_siblings", "evidence": folio["tree_evidence"],
            "shift": shift, "head_slot": head, "sibling_slots": siblings, "sibling_value": hex(marker)}
