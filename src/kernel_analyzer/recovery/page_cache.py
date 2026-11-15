"""Recover page-cache content through global inode lists and an exact Linux ISF.

Entry: super_blocks -> s_inodes -> inode.i_mapping -> XArray -> folio.
Never uses process/FD enumeration, disk files, expected strings, or hole padding.
Recovered paths are descriptive only; output names use kernel addresses.
"""
from __future__ import annotations
from collections import Counter
import hashlib
import tempfile
from contextlib import nullcontext
import json
import struct
import time

from kernel_analyzer.common.capture import EvidenceError, require, sha256_file
from kernel_analyzer.common.file_identity import inspect_identity
from .page_layout import PageLayout

PAGE = 4096


def bounded_spans(spans):
    for span in spans:
        if span['status'] != 'selected':
            yield span
            continue
        for offset in range(0, span['bytes'], 1024 * 1024):
            yield dict(span, bytes=min(1024 * 1024, span['bytes'] - offset),
                       physical_address=hex(int(span['physical_address'], 16) + offset),
                       file_offset=hex(int(span['file_offset'], 16) + offset))


def gaps(size, intervals):
    """Unknown file ranges, never inferred zero-filled sparse extents."""
    cursor, result = 0, []
    for start, end in sorted(intervals):
        require(0 <= start < end <= size and start >= cursor, "Invalid/overlapping extents")
        if start > cursor:
            result.append([cursor, start])
        cursor = end
    if cursor < size:
        result.append([cursor, size])
    return result


def entry_kind(value):
    if not value:
        return "empty"
    if value & 1:
        return "value"
    if value & 3 == 2:
        if value > 4096:
            return "node"
        return "sibling" if value >> 2 < 63 else "internal"
    return "folio"


def page_physical(pointer, vmemmap, address_mask, struct_page_size):
    # XArray slots can be canonical u64 while decoded pointers are normalized.
    # Use the same address representation before taking the difference.
    delta = (pointer & address_mask) - (vmemmap & address_mask)
    require(delta >= 0 and delta % struct_page_size == 0, "Folio outside aligned vmemmap")
    return delta // struct_page_size * PAGE


class Probe:
    def __init__(self, b, output, *, max_pages=2000000, max_recovered_bytes=256*1024*1024, scan_only=False):
        self.scan_only = scan_only
        self.max_pages = max_pages
        self.max_recovered_bytes = max_recovered_bytes
        self.b, self.case, self.output = b, b.case, output
        self.native = self.case.native_capture() if hasattr(self.case, 'native_capture') else None
        self.evf = self.image = None
        self.evidence_count = 0
        self.evidence_bytes = 0
        self.counters = Counter(recovered_bytes=0)
        self.issues = []
        self.sbs = []
        self.files = []
        self.start = time.monotonic()
        self.last_progress = self.start
        self.vmemmap_obj = b.kernel.object_from_symbol("vmemmap_base")
        self.direct_obj = b.kernel.object_from_symbol("page_offset_base")
        self.vmemmap = int(self.vmemmap_obj)
        self.direct = int(self.direct_obj)
        self.page_size = b.kernel.get_type("page").size
        self.flags = b.enum_choices("pageflags")
        self.page_layout = PageLayout(b.kernel.types)
        # Resolve only fields used here. Unrelated anonymous DWARF bitfields
        # need not be decodable to read page-cache metadata safely.
        self.offsets = {
            'folio': self.page_layout.offsets,
            'page': {'compound_head': b.kernel.types.field('page', 'compound_head')[0]},
            'xa_node': {name: b.kernel.types.field('xa_node', name)[0]
                        for name in ('slots', 'shift', 'offset', 'count', 'parent', 'array')},
        }
        require(self.page_size == 64, "This probe requires the verified 64-byte struct page")
        xa_type = b.kernel.get_type("xa_node")
        self.xa_node_size = xa_type.size
        slots = b.kernel.types.field('xa_node', 'slots')[1]
        require(slots['kind'] == 'array' and slots['count'] == 64,
                'Unsupported XArray slot count')
        require(slots['subtype']['kind'] == 'pointer' and
                self.offsets['xa_node']['slots'] + 64 * 8 <= self.xa_node_size <= 4096,
                'Invalid XArray node size or slot layout')
        self.evidence_sizes = {}
        for kind, names in {
            'inode': ('i_mode', 'i_ino', 'i_size', 'i_nlink', 'i_sb', 'i_mapping'),
            'address_space': ('host', 'nrpages', 'i_pages'),
            'dentry': ('d_parent', 'd_name', 'd_inode', 'd_sb'),
            'folio': ('flags', 'mapping', 'index', '_refcount'),
            'page': ('compound_head',),
        }.items():
            actual_kind = self.page_layout.kind if kind == 'folio' else kind
            members = {name: b.kernel.types.field(actual_kind, name) for name in names}
            extent = max(members[name][0] + b.kernel.types.size(members[name][1]) for name in names)
            require(0 < extent <= 4096, 'Unbounded metadata layout: ' + kind)
            self.evidence_sizes[kind] = extent
        require(max(self.evidence_sizes['folio'], self.evidence_sizes['page']) <= self.page_size,
                'Required folio metadata is outside the first struct page')
        try:
            self.evf = (output / 'evidence.jsonl').open('x', encoding='utf-8', buffering=1024 * 1024)
            self.image = self.case.image.open('rb')
            self.constants_evidence = [self.ev(self.vmemmap_obj), self.ev(self.direct_obj)]
        except Exception:
            self.close()
            raise

    def physical(self, spans):
        data = bytearray()
        for span in spans:
            require(span["status"] == "selected", "Attempt to read omitted physical bytes")
            if self.native is not None:
                from memory_analyzer._native import NativeError
                try:
                    block = self.native.read_file(int(span["file_offset"], 16), span["bytes"])
                except NativeError as exc:
                    raise EvidenceError(str(exc)) from exc
            else:
                self.image.seek(int(span["file_offset"], 16))
                block = self.image.read(span["bytes"])
            require(len(block) == span["bytes"], "Truncated image")
            data.extend(block)
        return bytes(data)

    def ev(self, obj, size=None):
        # Record the field's storage address, not its decoded pointer value.
        address = obj.vol.offset if hasattr(obj, "vol") else obj
        size = size if size is not None else obj.vol.size
        layer = getattr(self.b, 'layer', None)
        native = getattr(layer, 'native', None)
        if native is not None and type(address) is int and 0 <= address < 2**64 and type(size) is int and 0 <= size <= 4096:
            from memory_analyzer._native import NativeError
            try:
                item, line = native.evidence_record(address, size, self.evidence_count + 1)
            except NativeError as exc:
                raise EvidenceError(str(exc)) from exc
            if line is None:
                raise EvidenceError(f"Unavailable evidence: {item}")
            self.evidence_count += 1
            self.evidence_bytes += size
            self.evf.write(line)
            self.last_evidence = item
            return self.evidence_count
        item = self.b.evidence_at(address, size)
        require("raw_hex" in item and "physical_spans" in item, f"Unavailable evidence: {item}")
        raw = self.physical(item["physical_spans"])
        require(raw.hex() == item["raw_hex"], "Virtual/physical evidence mismatch")
        self.evidence_count += 1
        self.evidence_bytes += size
        item["id"] = self.evidence_count
        self.evf.write(json.dumps(item, separators=(",", ":")) + "\n")
        self.last_evidence = item
        return self.evidence_count

    def cstring(self, address, limit=128):
        raw = bytearray()
        for i in range(limit):
            byte = self.b.bytes_at(address + i, 1)
            if byte == b"\0":
                return raw.decode("utf-8", "backslashreplace"), self.ev(address, i + 1)
            raw.extend(byte)
        raise ValueError("String not terminated within bound")

    def walk_list(self, head, kind, member, limit, label, *, link_issues=None, direction="next"):
        b = self.b
        require(direction in ("next", "prev"), "Invalid list direction")
        opposite = "prev" if direction == "next" else "next"
        headaddr = b.norm(head.vol.offset)
        self.ev(head)
        current, previous = int(getattr(head, direction)), headaddr
        seen = set()
        offset = b.kernel.get_type(kind).relative_child_offset(member)
        while b.norm(current) != headaddr:
            address = b.norm(current)
            require(address and address not in seen, f"Broken/cyclic {label} list")
            require(len(seen) < limit, f"{label} traversal limit")
            seen.add(address)
            obj = b.obj(kind, address - offset)
            link = getattr(obj, member)
            ev = self.ev(link)
            observed_previous = b.norm(int(getattr(link, opposite)))
            if observed_previous != previous:
                require(link_issues is not None, f"{label} reverse-link mismatch")
                link_issues.append({"stage": label + "_reverse_link", "address": hex(address),
                                    "walk_direction": direction,
                                    "expected_previous": hex(previous), "observed_previous": hex(observed_previous),
                                    "evidence": ev, "continued_forward": True})
            following = int(getattr(link, direction))
            yield obj, ev
            previous, current = address, following
        if b.norm(int(getattr(head, opposite))) != previous:
            require(link_issues is not None, f"{label} closing-link mismatch")
            link_issues.append({"stage": label + "_closing_link", "address": hex(headaddr),
                                "walk_direction": direction,
                                "expected_previous": hex(previous), "observed_previous": hex(b.norm(int(getattr(head, opposite)))),
                                "evidence": self.ev(head)})

    def inode_candidates(self, head, issues, limit=100000):
        """Try the other head link when a live-capture forward chain is broken."""
        seen = set()
        for direction in ("next", "prev"):
            try:
                for ino, ev in self.walk_list(head, "inode", "i_sb_list", limit, "inode",
                                              link_issues=issues, direction=direction):
                    address = self.b.norm(ino.vol.offset)
                    if address in seen:
                        continue
                    require(len(seen) < limit, "inode unique traversal limit")
                    seen.add(address)
                    yield ino, ev
            except Exception as exc:
                issues.append({"stage": "inode_walk", "direction": direction, "error": str(exc)})
            else:
                break

    def inventory(self):
        b = self.b
        head = b.kernel.object_from_symbol("super_blocks")
        self.root = {"symbol": "super_blocks", "address": hex(head.vol.offset), "evidence": self.ev(head)}
        with (self.output / "inodes.jsonl").open("x", encoding="utf-8", buffering=1024 * 1024) as inv:
            try:
                for sb, sb_link in self.walk_list(head, "super_block", "s_list", 2048, "superblock"):
                    sr = {"address": hex(sb.vol.offset), "list_evidence": sb_link, "issues": [], "counts": Counter()}
                    self.sbs.append(sr)
                    try:
                        sr["id"], sr["id_evidence"] = self.cstring(sb.s_id.vol.offset, 32)
                        st = sb.s_type.dereference()
                        sr["type"], sr["type_name_evidence"] = self.cstring(int(st.name), 64)
                        sr["type_evidence"] = self.ev(sb.s_type)
                        sr["root"] = hex(int(sb.s_root))
                        sr["root_evidence"] = self.ev(sb.s_root)
                        sr["device_raw"] = int(sb.s_dev)
                        sr["device_evidence"] = self.ev(sb.s_dev)
                        # A live capture can disagree on reverse links while retaining a
                        # usable forward chain. Keep the discrepancy and still validate
                        # each inode's i_sb, mapping.host and folio ownership separately.
                        for ino, link_ev in self.inode_candidates(sb.s_inodes, sr["issues"]):
                            row = {"inode": hex(ino.vol.offset), "superblock": sr["address"], "list_evidence": link_ev}
                            self.counters["inodes"] += 1
                            sr["counts"]["inodes"] += 1
                            try:
                                require(b.norm(int(ino.i_sb)) == b.norm(sb.vol.offset), "inode.i_sb mismatch")
                                row.update(mode=int(ino.i_mode), inode_number=int(ino.i_ino), size=int(ino.i_size),
                                           nlink=int(ino.i_nlink), mapping=hex(int(ino.i_mapping)))
                                require(0 <= row["size"] <= (1 << 50), "Invalid inode size")
                                if row["mode"] & 0xf000 == 0x8000:
                                    row["file_identity"] = inspect_identity(b, ino.vol.offset)
                                    self.counters["regular_inodes"] += 1
                                    sr["counts"]["regular"] += 1
                                    row["metadata_evidence"] = self.ev(ino.vol.offset, self.evidence_sizes['inode'])
                                    if int(ino.i_mapping):
                                        mapping = ino.i_mapping.dereference()
                                        row["nrpages"] = int(mapping.nrpages)
                                        row["xa_head"] = hex(int(mapping.i_pages.xa_head))
                                        row["mapping_host"] = hex(int(mapping.host))
                                        if row["nrpages"] or int(mapping.i_pages.xa_head):
                                            row.update(fs_type=sr["type"], fs_id=sr["id"], fs_root=sr["root"],
                                                       mapping_evidence=self.ev(mapping.vol.offset, self.evidence_sizes['address_space']))
                                            self.files.append(row.copy())
                                            sr["counts"]["cache_candidates"] += 1
                            except Exception as exc:
                                row["error"] = str(exc)
                                self.counters["inode_metadata_errors"] += 1
                            inv.write(json.dumps(row, ensure_ascii=True, separators=(",", ":")) + "\n")
                    except Exception as exc:
                        sr["issues"].append(str(exc))
                    self.progress("inventory")
            except Exception as exc:
                self.issues.append({"stage": "super_blocks", "error": str(exc)})
        self.counters["superblocks"] = len(self.sbs)
        self.counters["cache_candidates"] = len(self.files)
        print(json.dumps({"stage": "inventory_complete", **self.counters}), flush=True)

    def progress(self, stage):
        now = time.monotonic()
        if now - self.last_progress >= 20:
            print(json.dumps({"stage": stage, "elapsed_seconds": round(now-self.start, 1), **self.counters}), flush=True)
            self.last_progress = now

    def tree(self, mapping, record):
        """Yield folio pointer and its XArray index, checking tags and node links."""
        b = self.b
        treeaddr = b.norm(mapping.i_pages.vol.offset)
        stack = [(int(mapping.i_pages.xa_head), 0, None, None, None, 0, record["mapping_evidence"])]
        seen, folios = set(), set()
        while stack:
            value, base, parent_addr, parent_shift, parent_slot, depth, evidence = stack.pop()
            kind = entry_kind(value)
            require(depth <= 12 and len(seen) <= 65536 and len(folios) <= 1000000, "XArray traversal bound")
            if kind in ("empty", "value"):
                record["entry_counts"][kind] += bool(value)
                if kind == "value":
                    record["exceptional_entries"].append({"index": base, "value": hex(value), "evidence": evidence})
                continue
            if kind != "node":
                require(kind == "folio", f"Unsupported root/internal XArray entry {value:#x}")
                require(b.norm(value) not in folios, "Duplicate folio pointer outside sibling encoding")
                folios.add(b.norm(value))
                yield value, base, evidence
                continue
            addr = b.norm(value - 2)
            require(addr not in seen, "Cyclic/duplicate XArray node")
            seen.add(addr)
            node = b.obj("xa_node", addr)
            raw = b.bytes_at(addr, self.xa_node_size)
            ev = self.ev(addr, self.xa_node_size)
            off = self.offsets["xa_node"]
            shift, offset, count = raw[off["shift"]], raw[off["offset"]], raw[off["count"]]
            parent = struct.unpack_from("<Q", raw, off["parent"])[0]
            array = struct.unpack_from("<Q", raw, off["array"])[0]
            require(shift <= 60 and shift % 6 == 0, "Invalid XArray shift")
            require(b.norm(array) == treeaddr, "XArray node.array mismatch")
            if parent_addr is None:
                require(parent == 0, "Root XArray node has parent")
            else:
                require(b.norm(parent) == parent_addr and shift + 6 == parent_shift and offset == parent_slot,
                        "XArray parent/shift/offset mismatch")
            slots = struct.unpack_from("<64Q", raw, off["slots"])
            require(sum(bool(v) for v in slots) == count, "XArray count mismatch")
            for n, item in enumerate(slots):
                if entry_kind(item) == "sibling":
                    target = item >> 2
                    require(target < n and entry_kind(slots[target]) in ("folio", "value"), "Invalid sibling target")
                    record["entry_counts"]["siblings"] += 1
                elif item:
                    stack.append((item, base + (n << shift), addr, shift, n, depth + 1, ev))
            record["entry_counts"]["nodes"] += 1

    def path_hint(self, row):
        b = self.b
        ino = b.obj("inode", int(row["inode"], 16))
        result = {"basis": "first inode dentry alias; filesystem-relative, not a process or host mount path", "evidence": []}
        try:
            result["evidence"].append(self.ev(ino.i_dentry))
            first = int(ino.i_dentry.first)
            if not first:
                result["status"] = "no_dentry_alias"
                return result
            dummy = b.obj("dentry", 0)
            alias_off = dummy.d_u.d_alias.vol.offset
            dent = b.obj("dentry", first - alias_off)
            require(b.norm(int(dent.d_inode)) == b.norm(ino.vol.offset), "Dentry alias inode mismatch")
            parts, seen = [], set()
            for _ in range(128):
                addr = b.norm(dent.vol.offset)
                require(addr not in seen, "Dentry path cycle")
                seen.add(addr)
                require(b.norm(int(dent.d_sb)) == b.norm(int(row["superblock"], 16)), "Dentry superblock mismatch")
                result["evidence"].append(self.ev(dent.vol.offset, self.evidence_sizes['dentry']))
                if addr == b.norm(int(row["fs_root"], 16)):
                    result.update(status="filesystem_root_reached", path="/" + "/".join(reversed(parts)))
                    return result
                length = int(dent.d_name.len)
                require(0 < length <= 255, "Invalid dentry name length")
                nameptr = int(dent.d_name.name)
                name = b.bytes_at(nameptr, length)
                result["evidence"].append(self.ev(nameptr, length))
                require(b"\0" not in name and b"/" not in name, "Invalid dentry name component")
                parts.append(name.decode("utf-8", "backslashreplace"))
                parent = int(dent.d_parent)
                if b.norm(parent) == addr:
                    result.update(status="disconnected_or_synthetic", path="/".join(reversed(parts)))
                    return result
                dent = b.obj("dentry", parent)
            raise ValueError("Dentry depth bound")
        except Exception as exc:
            result.update(status="partial", error=str(exc))
        return result

    def recover(self, row):
        # Keep payload bytes on bounded disk scratch, not two growing RAM copies.
        with tempfile.TemporaryFile(dir=self.output) as spool:
            return self._recover(row, spool)

    def _recover(self, row, spool):
        b = self.b
        record = dict(row, entry_counts=Counter(), exceptional_entries=[], folios=[], issues=[], extents=[])
        record["file_identity"] = row.get("file_identity") or inspect_identity(b, row["inode"])
        ino = b.obj("inode", int(row["inode"], 16))
        mapping = ino.i_mapping.dereference()
        blocks = []
        previous_spans = []
        try:
            require(b.norm(int(mapping.host)) == b.norm(ino.vol.offset), "Mapping owned by a different inode; not followed")
            for ptr, expected_index, tree_ev in self.tree(mapping, record):
                fr = {"folio": hex(ptr), "tree_index": expected_index, "tree_evidence": tree_ev}
                record["folios"].append(fr)
                try:
                    phys = page_physical(ptr, self.vmemmap, b.layer.address_mask, self.page_size)
                    require(self.case.locate(phys) is not None, "Folio PFN outside recorded RAM")
                    raw = b.bytes_at(ptr, 64)
                    fr["metadata_evidence"] = self.ev(ptr, 64)
                    off = self.offsets["folio"]
                    flags = int.from_bytes(raw[off["flags"]:off["flags"]+8], "little")
                    owner = struct.unpack_from("<Q", raw, off["mapping"])[0]
                    index = struct.unpack_from("<Q", raw, off["index"])[0]
                    refcount = struct.unpack_from("<i", raw, off["_refcount"])[0]
                    compound = struct.unpack_from("<Q", raw, self.offsets["page"]["compound_head"])[0]
                    require(compound & 1 == 0, "XArray points to a tail page")
                    require(b.norm(owner) == b.norm(mapping.vol.offset), "Folio mapping mismatch")
                    require(index == expected_index, "Folio/XArray index mismatch")
                    require(refcount > 0, "Non-positive folio reference count")
                    large = bool(flags & (1 << self.flags["PG_head"]))
                    pages, count_evidence = self.page_layout.page_count(b, ptr, large, self.ev)
                    fr['metadata_type'] = self.page_layout.kind
                    if large:
                        fr['page_count_source'] = self.page_layout.count_member or 'page[1].compound_order'
                        fr["large_pages_evidence"] = count_evidence
                    require(1 <= pages <= 262144 and pages & (pages-1) == 0, "Invalid folio page count")
                    require(index % pages == 0 and phys % (pages*PAGE) == 0, "Folio extent alignment mismatch")
                    fr.update(index=index, pages=pages, physical_address=hex(phys), flags=hex(flags), refcount=refcount,
                              uptodate=bool(flags & (1 << self.flags["PG_uptodate"])),
                              dirty=bool(flags & (1 << self.flags["PG_dirty"])))
                    self.counters["validated_folios"] += 1
                    self.counters["validated_cache_pages"] += pages
                    require(self.max_pages is None or self.counters["validated_cache_pages"] <= self.max_pages, "Global page bound")
                    start = index * PAGE
                    if start >= row["size"]:
                        fr["status"] = "beyond_observed_file_size"
                        continue
                    length = min(pages*PAGE, row["size"]-start)
                    spans = self.case.spans(phys, length)
                    fr["coverage"] = spans
                    fr["file_offset"] = start
                    if not fr["uptodate"]:
                        fr["status"] = "not_uptodate_not_exported"
                        continue
                    fr["status"] = "coverage_checked"
                    offset = start
                    for span in bounded_spans(spans):
                        self.counters["bytes_" + span["status"]] += span["bytes"]
                        if span["status"] == "selected":
                            require(self.max_recovered_bytes is None or self.counters["recovered_bytes"] + span["bytes"] <= self.max_recovered_bytes, "Recovery byte bound")
                            data = self.physical([span])
                            pa = int(span["physical_address"], 16)
                            direct_data = b.layer.read(self.direct + pa, span["bytes"], pad=False)
                            require(data == direct_data, "Direct-map/raw LiME payload mismatch")
                            # Record only verified bytes; omitted extents never become zeros.
                            blocks.append((offset, spool.tell(), len(data)))
                            spool.write(data)
                            previous_spans.append({"file_offset": offset, "bytes": len(data),
                                                   "physical_address": span["physical_address"],
                                                   "dump_file_offset": span["file_offset"],
                                                   "sha256": hashlib.sha256(data).hexdigest(),
                                                   "folio": hex(ptr), "folio_evidence": fr["metadata_evidence"]})
                            self.counters["recovered_bytes"] += len(data)
                        offset += span["bytes"]
                except Exception as exc:
                    fr.update(status="error", error=str(exc))
                    record["issues"].append({"folio": hex(ptr), "error": str(exc)})
        except Exception as exc:
            record["issues"].append({"stage": "page_cache", "error": str(exc)})
        record["observed_pages"] = sum(f.get("pages", 0) for f in record["folios"])
        record["nrpages_match"] = record["observed_pages"] == row["nrpages"]
        if not record["nrpages_match"]:
            record["issues"].append({"stage": "nrpages", "recorded": row["nrpages"], "observed": record["observed_pages"]})
        blocks.sort(key=lambda p: p[0])
        try:
            missing = gaps(row["size"], [(s, s+n) for s,_,n in blocks])
        except Exception as exc:
            record["issues"].append({"stage": "extents", "error": str(exc)})
            blocks, missing = [], [[0, row["size"]]] if row["size"] else []
        record["missing_file_ranges"] = missing
        record["recovered_bytes"] = sum(n for _,_,n in blocks)
        record["payload_provenance"] = previous_spans
        record["path_hint"] = self.path_hint(row)
        if blocks:
            folder = self.output / "recovered" / ("inode-" + row["inode"][2:])
            if not self.scan_only:
                folder.mkdir(parents=True)
            merged = []
            for offset, position, length in blocks:
                if merged and merged[-1][0] + merged[-1][2] == offset:
                    merged[-1][1].append((position, length))
                    merged[-1][2] += length
                else:
                    merged.append([offset, [(position, length)], length])
            for offset, pieces, length in merged:
                name = "complete.bin" if not missing and not record["issues"] else f"extent-{offset:016x}-{length:x}.bin"
                dest = folder / name
                digest = hashlib.sha256()
                with (nullcontext(None) if self.scan_only else dest.open("xb")) as out:
                    for position, size in pieces:
                        spool.seek(position)
                        while size:
                            data = spool.read(min(size, 1024 * 1024))
                            require(bool(data), "Truncated recovery scratch")
                            digest.update(data)
                            if out is not None:
                                out.write(data)
                            size -= len(data)
                checksum = digest.hexdigest()
                if not self.scan_only:
                    require(sha256_file(dest) == checksum, "Export verification failed")
                record["extents"].append({"file_offset": offset, "bytes": length, "sha256": checksum,
                                           "output": dest.relative_to(self.output).as_posix()})
            record["status"] = "complete_observed_size" if not missing and not record["issues"] else "partial_content"
        else:
            record["status"] = "unresolved" if record["issues"] else "no_content_recovered"
        self.counters[record["status"]] += 1
        record["content_saved"] = not self.scan_only
        self.counters["files_analyzed"] += 1
        target = self.output / "files" / ("inode-" + row["inode"][2:] + ".json")
        should_write = (not self.scan_only) or bool(record.get("extents")) or bool(record.get("issues"))
        if should_write:
            target.write_text(json.dumps(record, ensure_ascii=True, separators=(",", ":")) + "\n", encoding="utf-8")
        brief = {k: record[k] for k in ("inode", "inode_number", "superblock", "fs_type", "fs_id", "size", "nlink", "nrpages", "status", "recovered_bytes", "path_hint", "extents")}
        brief["report"] = str(target.relative_to(self.output)).replace("\\", "/") if should_write else None
        brief["issue_count"] = len(record["issues"])
        brief["_record"] = record
        return brief

    def close(self):
        if self.evf is not None:
            self.evf.close()
        if self.image is not None:
            self.image.close()
