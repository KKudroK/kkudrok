"""Validate actual collector contracts, never infer capture identity from filenames."""

import re
from pathlib import Path

from kernel_analyzer.common.capture import DumpCase
from kernel_analyzer.relations.kernel_io import Cache, Layout, choose_isf

from ..contracts import InputRecord
from ..memory.elf_backend import CoreProcessEntry
from ..util import SDKError, load_json, sha256

MODES = ("relations", "network", "files", "terminal", "printk", "forensics")


def require(ok, code, message):
    if not ok:
        raise SDKError(code, message)


def integer(value, name, minimum=0, maximum=2**63 - 1):
    require(type(value) is int and minimum <= value <= maximum, "invalid_integer", f"{name} 값이 잘못됐습니다.")
    return value


def input_record(name, kind, path, status, start=None, end=None, expected=None, *, verify_hashes=True):
    path = Path(path).resolve(strict=True)
    before = path.stat()
    if verify_hashes:
        digest = sha256(path)
    else:
        digest = expected if isinstance(expected, str) and expected else f"stat:{before.st_size}:{before.st_mtime_ns}"
    after = path.stat()
    require(
        (before.st_size, before.st_mtime_ns, before.st_ctime_ns)
        == (after.st_size, after.st_mtime_ns, after.st_ctime_ns),
        "input_changed",
        "검증 중 입력이 바뀌었습니다.",
    )
    require(not verify_hashes or expected is None or digest == expected, "hash_mismatch", f"수집 기록과 파일 해시가 다릅니다: {name}")
    return InputRecord(
        name,
        kind,
        path,
        digest,
        after.st_size,
        status,
        str(start) if start is not None else None,
        str(end) if end is not None else None,
    )


def validate_request(request):
    if not getattr(request, "allow_empty_pods", False):
        require(bool(request.poddump_manifests), "missing_manifest", "PodDump manifest가 필요합니다.")
    require(
        bool(request.engines) and len(set(request.engines)) == len(request.engines),
        "invalid_engines",
        "분석기를 하나 이상, 중복 없이 지정하세요.",
    )
    require(
        bool(request.kernel_submodes)
        and set(request.kernel_submodes) <= set(MODES)
        and len(set(request.kernel_submodes)) == len(request.kernel_submodes),
        "invalid_modes",
        "잘못된 커널 분석 범위입니다.",
    )
    integer(request.clock_ticks, "clock_ticks", 1, 100000)
    require(
        request.clock_ticks == 100,
        "unsupported_clock_ticks",
        "현재 커널 연결부는 Linux x86-64 USER_HZ=100 수집본을 지원합니다.",
    )
    require(
        request.timeout_seconds is None or request.timeout_seconds > 0,
        "invalid_timeout",
        "시간 제한은 양수여야 합니다.",
    )
    out = Path(request.output_dir).resolve()
    kdir = Path(request.kernel_dump_dir).resolve()
    if kdir.is_file():
        kdir = kdir.parent
    input_dirs = [kdir, *[Path(p).resolve() for p in request.poddump_core_dirs]]
    input_files = [Path(p).resolve(strict=True) for p in request.poddump_manifests]
    symbols = Path(request.isf_path).resolve(strict=True)
    (input_dirs if symbols.is_dir() else input_files).append(symbols)
    require(
        not any(out == p or out.is_relative_to(p) or p.is_relative_to(out) for p in input_dirs)
        and not any(out == p or p.is_relative_to(out) for p in input_files),
        "output_inside_input",
        "결과 폴더는 입력 폴더 밖에 지정하세요.",
    )
    require(not out.exists(), "output_exists", "결과 폴더가 이미 있습니다. 새 경로를 지정하세요.")


def validate_inputs(request):
    verify_hashes = bool(request.verify_hashes)
    case = DumpCase(Path(request.kernel_dump_dir), verify_hashes=verify_hashes)
    try:
        km = case.manifest
        require(km["status"] != "failed", "failed_kernel_capture", "실패한 KernelDump 수집본입니다.")
        source = km.get("source") or {}
        node, boot = source.get("node"), source.get("boot_id")
        require(
            isinstance(node, str) and bool(node) and isinstance(boot, str) and bool(boot),
            "missing_capture_identity",
            "KernelDump의 node와 boot_id가 필요합니다.",
        )
        isf = choose_isf(Path(request.isf_path).resolve(strict=True), km)
        layout, _ = Layout.load(isf, Cache(None))
        banner = source.get("kernel_banner")
        require(
            not banner or layout.banner.rstrip(b"\0\n").decode("utf-8") == banner.rstrip("\0\n"),
            "isf_banner_mismatch",
            "ISF와 KernelDump의 커널 설명이 다릅니다.",
        )
        records = [
            input_record(
                "lime:primary",
                "kernel_lime",
                case.image,
                km["status"],
                km.get("start_ns"),
                km.get("end_ns"),
                km.get("lime_sha256"),
                verify_hashes=verify_hashes,
            ),
            input_record(
                "kernel:ranges",
                "kernel_ranges",
                case.ledger,
                km["status"],
                expected=km.get("ranges_sha256"),
                verify_hashes=verify_hashes,
            ),
            input_record(
                "kernel:manifest",
                "kernel_manifest",
                case.directory / "manifest.json",
                km["status"],
                expected=case.manifest_sha256,
                verify_hashes=verify_hashes,
            ),
            input_record("kernel:isf", "kernel_isf", isf, "provided", verify_hashes=verify_hashes),
        ]
        entries, metadata, warnings = {}, {}, []
        if km["status"] != "complete_for_policy":
            warnings.append({"code": "partial_kernel_capture", "message": "커널 수집이 일부만 완료됐습니다."})
        manifests = tuple(dict.fromkeys(Path(p).resolve(strict=True) for p in request.poddump_manifests))
        for mi, mp in enumerate(manifests):
            raw = load_json(mp, 64 * 1024 * 1024)
            require(
                isinstance(raw, dict) and raw.get("tool") == "PodDump" and raw.get("schema") == 2,
                "poddump_schema",
                "PodDump schema 2 manifest가 필요합니다.",
            )
            require(
                raw.get("node") == node and raw.get("boot_id") == boot,
                "capture_identity_mismatch",
                "PodDump와 KernelDump의 노드 또는 부팅 정보가 다릅니다.",
            )
            rows = raw.get("processes")
            require(isinstance(rows, list) and bool(rows), "missing_processes", "PodDump 프로세스 목록이 비었습니다.")
            records.append(
                input_record(
                    f"pod:manifest:{mi}",
                    "poddump_manifest",
                    mp,
                    "provided",
                    raw.get("begin_ns"),
                    raw.get("end_ns"),
                    verify_hashes=verify_hashes,
                )
            )
            for row in rows:
                require(isinstance(row, dict), "invalid_process", "프로세스 항목이 잘못됐습니다.")
                ident = row.get("identity") or {}
                pid = integer(ident.get("pid"), "PID", 1, 2**31 - 1)
                ticks = integer(ident.get("starttime", ident.get("starttime_ticks")), "starttime")
                key = f"{pid}:{ticks}"
                if row.get("status") not in ("complete", "partial"):
                    warnings.append(
                        {
                            "code": "core_not_collected",
                            "target_id": key,
                            "status": row.get("status"),
                            "message": "수집되지 않은 프로세스를 분석 대상에서 제외했습니다.",
                        }
                    )
                    continue
                filename = row.get("file") or row.get("partial_file")
                require(
                    isinstance(filename, str) and filename in (f"{pid}_{ticks}.core", f"{pid}_{ticks}.core.partial"),
                    "unsafe_core_path",
                    "Core 파일명과 PID·시작 시각이 맞지 않습니다.",
                )
                candidates = {
                    p.resolve()
                    for d in (mp.parent, *map(Path, request.poddump_core_dirs))
                    if (p := d / filename).is_file() and p.resolve().is_relative_to(d.resolve())
                }
                require(
                    len(candidates) == 1, "ambiguous_or_missing_core", f"Core를 하나로 정할 수 없습니다: {filename}"
                )
                cp = candidates.pop()
                details = row.get("details") or {}
                coverage = details.get("coverage") or {}
                runs = coverage.get("captured_runs")
                require(isinstance(runs, list) and bool(runs), "missing_coverage", "Core의 수집 범위가 필요합니다.")
                expected = []
                last_end = 0
                for r in runs:
                    a, b = (
                        integer(r.get("start"), "run start", maximum=2**64 - 1),
                        integer(r.get("end"), "run end", 1, 2**64),
                    )
                    off = integer(r.get("file_offset"), "file_offset")
                    require(last_end <= a < b, "invalid_coverage", "Core 수집 범위가 겹치거나 순서가 잘못됐습니다.")
                    expected.append((a, b, off))
                    last_end = b
                partial = row["status"] == "partial"
                require(
                    coverage.get("complete") is (not partial),
                    "invalid_coverage_status",
                    "수집 상태와 범위 기록이 다릅니다.",
                )
                if partial:
                    integer(details.get("durable_ns"), "durable_ns")
                    integer(details.get("partial_retained_ns"), "partial_retained_ns")
                    warnings.append(
                        {
                            "code": "partial_core_capture",
                            "target_id": key,
                            "message": "Core의 일부 범위만 수집됐습니다.",
                        }
                    )
                expected_hash = details.get("core_sha256")
                require(
                    expected_hash is None
                    or isinstance(expected_hash, str)
                    and re.fullmatch(r"[0-9a-f]{64}", expected_hash),
                    "invalid_core_hash",
                    "수집 기록의 Core SHA-256 형식이 잘못됐습니다.",
                )
                if expected_hash is None:
                    warnings.append(
                        {
                            "code": "acquisition_core_hash_absent",
                            "target_id": key,
                            "message": "수집 때 기록한 Core 해시가 없습니다. 현재 입력의 해시를 기록하고 분석 전후에 대조합니다.",
                        }
                    )
                entry = CoreProcessEntry(
                    pid=pid,
                    core_path=cp,
                    starttime_ticks=ticks,
                    boot_id=boot,
                    node=node,
                    pod_uid=raw.get("pod_uid"),
                    container_id=ident.get("container_id"),
                    cgroup=ident.get("cgroup"),
                    manifest_path=mp,
                    expected_sha256=expected_hash,
                    captured_runs=[(a, b) for a, b, _ in expected],
                    expected_segments=expected,
                    capture_status=row["status"],
                    coverage_complete=not partial,
                    begin_ns=row.get("begin_ns", raw.get("begin_ns")),
                    end_ns=row.get("end_ns", raw.get("end_ns")),
                )
                core_stat = cp.stat()
                if verify_hashes:
                    measured_hash = entry.sha256()
                else:
                    measured_hash = expected_hash or f"stat:{core_stat.st_size}:{core_stat.st_mtime_ns}"
                core = entry.open_core(verify_hash=verify_hashes)
                require(
                    not core.prpsinfo or core.prpsinfo.get("pid") == pid,
                    "core_pid_mismatch",
                    "Core의 프로세스 번호와 manifest가 다릅니다.",
                )
                require(
                    not core.note_issues, "invalid_core_notes", f"Core의 CPU 기록이 잘못됐습니다: {core.note_issues}"
                )
                tids = details.get("tids")
                if tids is not None:
                    require(
                        isinstance(tids, list)
                        and all(type(t) is int and t > 0 for t in tids)
                        and len(set(tids)) == len(tids)
                        and set(tids) == set(core.thread_ids)
                        and pid in tids,
                        "thread_census_mismatch",
                        "Core와 manifest의 스레드 목록이 다릅니다.",
                    )
                require(key not in entries, "duplicate_process_identity", f"같은 실행의 Core가 여러 개입니다: {key}")
                entries[key], metadata[key] = entry, raw
                records.append(
                    input_record(
                        f"core:{key}",
                        "poddump_core",
                        cp,
                        row["status"],
                        entry.begin_ns,
                        entry.end_ns,
                        measured_hash,
                        verify_hashes=False,
                    )
                )
        if manifests or not getattr(request, "allow_empty_pods", False):
            require(bool(entries), "no_usable_cores", "분석할 수 있는 Core가 하나 이상 필요합니다.")
        # PID reuse across manifests cannot be sent to a PID-only kernel selector.
        require(
            len({e.pid for e in entries.values()}) == len(entries),
            "ambiguous_pid_generation",
            "한 요청에 같은 PID의 서로 다른 실행이 있습니다. 수집본별로 나눠 분석하세요.",
        )
        return case, isf, entries, metadata, tuple(records), tuple(warnings)
    except BaseException:
        case.close()
        raise
