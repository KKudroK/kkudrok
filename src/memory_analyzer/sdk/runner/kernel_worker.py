"""Isolated legacy command adapters: no global stdout mutation in the caller."""

import sys
import traceback
from pathlib import Path

from ..util import atomic_json, load_json, now


def main(config_path):
    from .process_control import await_owner

    await_owner(Path(load_json(config_path)["output_dir"]) / "cache/kernel_owner_ready.json")
    from kernel_analyzer.common.isf import isf_scope

    with isf_scope():
        return _run(config_path)


def _run(config_path):
    from kernel_analyzer.cli import main as kernel_main

    from ..memory.native_backend import backend_info

    # Validate deployment before running analysis; missing/invalid forced Rust
    # must never be reported as successful Python acceleration.
    backend_info()

    cfg = load_json(config_path)
    root = Path(cfg["output_dir"])
    modules, reports = {}, {}
    common = ["--case", cfg["kernel_dump_dir"], "-s", cfg["isf_path"]]
    manifests = cfg["poddump_manifests"]
    cfg["poddump_core_dirs"] = list(dict.fromkeys([*manifests, *cfg["poddump_core_dirs"]]))
    pids = cfg["pids"]

    # Worker's only writable roots are supplied output paths; inputs stay read-only.
    def run(mode, output, extra):
        atomic_json(root / "cache/kernel_progress.json", {"stage": mode, "status": "running", "updated_at": now()})
        try:
            rc = kernel_main([mode, *common, "-o", str(output), *extra])
            envelope = load_json(output / "result.json") if (output / "result.json").is_file() else None
            if envelope is None:
                raise RuntimeError(f"{mode}: result.json이 없습니다 (exit={rc}).")
            for name, record in envelope["modules"].items():
                modules[name] = {**record, "engine_result": str(output / "result.json")}
                if record.get("report"):
                    reports[name] = str(output / record["report"])
            if envelope.get("errors"):
                modules[mode + "_envelope"] = {"status": "partial", "errors": envelope["errors"]}
            if not envelope.get("capture", {}).get("post_analysis_hash_verified"):
                modules[mode + "_integrity"] = {"status": "failed", "error": "커널 입력의 실행 후 해시 검증 실패"}
        except Exception as exc:  # noqa: BLE001 -- isolate one engine; retain traceback and failure
            traceback.print_exc()
            modules[mode] = {"status": "failed", "error": str(exc)}
        atomic_json(root / "details/kernel_worker_result.json", {
            "modules": modules, "reports": reports, "acceleration": backend_info(),
        })

    selected = cfg["kernel_submodes"]
    base_modes = {"relations", "network", "files", "terminal", "printk"}
    if base_modes <= set(selected):
        run(
            "all",
            root / "details/kernel",
            ["-m", *manifests, "--pid", *map(str, pids), "--core-dir", *cfg["poddump_core_dirs"]],
        )
    else:
        # Network accepts PIDs, so obtain verified target IDs first. Never broaden
        # to the entire node if identity validation is incomplete or unavailable.
        verified = pids
        if "network" in selected:
            out = root / "details/kernel/identity"
            run("relations", out, ["-m", *manifests, "--pid", *map(str, pids), "--feature", "identity"])
            if "relations" in reports:
                data = load_json(reports.pop("relations"))
                rejected = set(data["coverage"].get("missing_pids", [])) | set(
                    data["coverage"].get("identity_rejected_pids", [])
                )
                verified = [p for p in pids if p not in rejected]
            else:
                verified = []
            modules["identity"] = modules.pop("relations")
        for mode in selected:
            if mode == "forensics":
                continue
            extra = []
            if mode in ("relations", "terminal"):
                extra += ["-m", *manifests, "--pid", *map(str, pids)]
            if mode == "network":
                if not verified:
                    modules[mode] = {
                        "status": "failed",
                        "error": "확인된 PodDump 대상이 없어 네트워크 분석을 실행하지 않았습니다.",
                    }
                    continue
                extra += ["--pid", *map(str, verified)]
            run(mode, root / "details/kernel" / mode, extra)
    if "forensics" in selected:
        from kernel_analyzer.forensics.shared import preparation_scope

        with preparation_scope():
            run(
                "forensics",
                root / "details/kernel_forensics",
                ["-m", *manifests, "--pid", *map(str, pids), "--core-dir", *cfg["poddump_core_dirs"]],
            )
    atomic_json(root / "details/kernel_worker_result.json", {
        "modules": modules, "reports": reports, "acceleration": backend_info(),
    })
    atomic_json(root / "cache/kernel_progress.json", {"stage": "kernel_finished", "updated_at": now(), "modules": modules})
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1]))
