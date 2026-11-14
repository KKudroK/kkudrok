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

    import os

    progress_path = root / "cache/kernel_progress.json"
    os.environ["KKUDROK_KERNEL_PROGRESS_FILE"] = str(progress_path)

    # Worker's only writable roots are supplied output paths; inputs stay read-only.
    def run(mode, output, extra):
        atomic_json(progress_path, {"stage": mode, "status": "running", "updated_at": now()})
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
            cap = envelope.get("capture", {})
            if (cfg.get("verify_hashes") and not cap.get("post_analysis_hash_verified")) or (
                cap.get("post_analysis_stat_verified") is False
            ):
                modules[mode + "_integrity"] = {"status": "failed", "error": "커널 입력의 실행 후 무결성 검증 실패"}
        except Exception as exc:  # noqa: BLE001 -- isolate one engine; retain traceback and failure
            traceback.print_exc()
            modules[mode] = {"status": "failed", "error": str(exc)}
        atomic_json(root / "details/kernel_worker_result.json", {
            "modules": modules, "reports": reports, "acceleration": backend_info(),
        })

    selected = cfg["kernel_submodes"]
    base_modes = {"relations", "network", "files", "terminal", "printk"}
    manifest_flags = ["-m", *manifests] if manifests else []
    pid_flags = ["--pid", *map(str, pids)] if pids else []
    core_flags = ["--core-dir", *cfg["poddump_core_dirs"]] if cfg["poddump_core_dirs"] else []
    if base_modes <= set(selected):
        run(
            "all",
            root / "details/kernel",
            [*manifest_flags, *pid_flags, *core_flags],
        )
    else:
        # Network accepts PIDs, so obtain verified target IDs first. Never broaden
        # to the entire node if identity validation is incomplete or unavailable.
        verified = pids
        if "network" in selected and pids:
            out = root / "details/kernel/identity"
            run("relations", out, [*manifest_flags, *pid_flags, "--feature", "identity"])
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
            if mode in ("relations", "terminal") and (manifests or pids):
                extra += [*manifest_flags, *pid_flags]
            if mode == "relations" and not (manifests or pids):
                continue
            if mode == "network":
                if manifests and not verified:
                    modules[mode] = {
                        "status": "failed",
                        "error": "확인된 PodDump 대상이 없어 네트워크 분석을 실행하지 않았습니다.",
                    }
                    continue
                if verified:
                    extra += ["--pid", *map(str, verified)]
            run(mode, root / "details/kernel" / mode, extra)
    if "forensics" in selected and pids:
        from kernel_analyzer.forensics.shared import preparation_scope

        rel_report = reports.get("relations") or reports.get("identity")
        prev_rel_env = os.environ.get("KKUDROK_RELATIONS_REPORT")
        if rel_report:
            os.environ["KKUDROK_RELATIONS_REPORT"] = str(rel_report)
        try:
            with preparation_scope():
                run(
                    "forensics",
                    root / "details/kernel_forensics",
                    [*manifest_flags, *pid_flags, *core_flags],
                )
        finally:
            if prev_rel_env is None:
                os.environ.pop("KKUDROK_RELATIONS_REPORT", None)
            else:
                os.environ["KKUDROK_RELATIONS_REPORT"] = prev_rel_env
    atomic_json(root / "details/kernel_worker_result.json", {
        "modules": modules, "reports": reports, "acceleration": backend_info(),
    })
    atomic_json(root / "cache/kernel_progress.json", {"stage": "kernel_finished", "updated_at": now(), "modules": modules})
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1]))
