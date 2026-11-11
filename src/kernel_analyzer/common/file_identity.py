"""Common same-dump file identity and recovery classification, independent of paths."""
from kernel_analyzer.common.capture import require

ADDRESS_MASK = (1 << 48) - 1


def normalized_address(value):
    if value is None:
        return None
    number = int(value, 0) if isinstance(value, str) else int(value)
    return f"0x{number & ADDRESS_MASK:012x}" if number else None


def identity_from_row(row, image_sha256):
    return {"image_sha256": image_sha256, "inode_address": normalized_address(row.get("inode_address")),
            "superblock_address": normalized_address(row.get("superblock")),
            "inode_number": row.get("inode_number", row.get("inode")),
            "mapping_address": normalized_address(row.get("mapping_address", row.get("mapping"))),
            "address_normalization": "unsigned_x86_64_low_48_bits", "evidence": {}, "issues": []}


def inspect_identity(backend, inode_address):
    result = identity_from_row({"inode_address": inode_address}, backend.case.manifest["lime_sha256"])
    inode = backend.obj("inode", int(inode_address, 0) if isinstance(inode_address, str) else inode_address)
    for field, key, pointer in (("i_sb", "superblock_address", True), ("i_ino", "inode_number", False),
                                ("i_mapping", "mapping_address", True)):
        try:
            obj = inode.member(field)
            result[key] = normalized_address(int(obj)) if pointer else int(obj)
            result["evidence"][field] = backend.evidence(obj)
        except backend.errors as exc:
            result["issues"].append({"field": field, "error": str(exc)})
    return result


def classify_content(size, intervals, *, ownership_verified=True, position_verified=True,
                     metadata_conflict=False, content_conflict=False):
    if not ownership_verified or not position_verified or metadata_conflict or content_conflict:
        return "unverified_fragments"
    merged = []
    for start, end in sorted(intervals):
        require(0 <= start < end and (size is None or end <= size), "Invalid file extent")
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(end, merged[-1][1])
        else:
            merged.append([start, end])
    if size is None:
        return "size_unknown"
    if size == 0:
        return "empty_observed_size"
    if not merged:
        return "no_content_available"
    return "full_observed_size" if merged == [[0, size]] else "partial_content"


def same_file_object(left, right):
    if not left.get("image_sha256") or left["image_sha256"] != right.get("image_sha256"):
        return False
    if not left.get("inode_address") or normalized_address(left["inode_address"]) != normalized_address(right.get("inode_address")):
        return False
    for key in ("superblock_address", "mapping_address", "inode_number"):
        a, b = left.get(key), right.get(key)
        if a is not None and b is not None:
            if key.endswith("address"):
                a, b = normalized_address(a), normalized_address(b)
            if a != b:
                return False
    return True
