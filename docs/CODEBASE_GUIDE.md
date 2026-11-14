# KKudroK 코드베이스 완전 가이드

`kkudrok`은 쿠버네티스(Kubernetes) 노드의 커널 메모리(`KernelDump`)와 파드 안 프로세스 메모리(`PodDump`)를 함께 읽어, 살아 있는 파드는 물론 이미 삭제된 파드의 흔적, 열려 있던 소켓과 아직 읽지 않은 통신 내용, 디스크에서 지워진 파일, 프로그램 메모리에 들어 있던 변수·호출 흐름·문자열을 복원해 SQLite 데이터베이스에 저장하고 CLI 화면으로 보여주는 오프라인 메모리 포렌식 도구다.

> **유지보수 규칙**: 코드, CLI 명령·옵션, 커널/런타임 분석 로직, DB 스키마를 바꿀 때는 이 문서의 해당 장도 같은 작업에서 반드시 함께 고친다.

---

## 1. 핵심 구조와 전체 처리 흐름

먼저 주요 용어부터 정리한다.
- **KernelDump(커널 덤프)**: 리눅스 운영체제 전체가 쓰는 커널 메모리 영역을 `LiME` 형식으로 저장한 파일(`memory.lime`, `ranges.jsonl`, `manifest.json`)이다.
- **PodDump(파드 덤프)**: 특정 파드 안의 개별 프로세스 가상 메모리를 `ELF Core` 형식으로 저장한 파일(`<pid>_<starttime>.core`, `manifest.json`)이다.
- **ISF(Intermediate Symbol Format)**: 특정 리눅스 커널 버전 안에서 구조체 이름과 각 칸의 바이트 위치(오프셋)가 어디 있는지 적어 둔 JSON 지도 파일이다.
- **SQLite (`analysis.db`)**: 분석 결과를 조건 검색하기 좋게 표(테이블)로 저장해 둔 단일 데이터베이스 파일이다.

`kkudrok`의 데이터 흐름은 다음 6단계로 움직인다.

1. **입력 검증 및 적재 (`sdk/ingest/`, `sdk/memory/`)**: `PodDump`의 Core·manifest와 `KernelDump`의 LiME·`ISF`를 확인하고 주소 변환기(`kernel_translator.py`, `native` Rust 확장)를 준비한다.
2. **커널·런타임 병렬 분석 (`sdk/runner/`, `kernel_analyzer/`, `*_runtime_analyzer/`)**: 커널 작업자가 프로세스·파일·소켓·네임스페이스·SLAB(커널 작은 메모리 조각 칸)을 뽑고, 동시에 각 `PodDump` Core마다 언어를 식별한 뒤 Go·Rust·Native(C·C++) 전용 분석기를 별도 작업 프로세스에서 실행한다.
3. **수직·수평 연결 (`sdk/storage/pod_inventory.py`, `sdk/query/cluster.py`)**: 노드 → 파드 → 컨테이너 → 프로세스 → 자원/코드로 내려가는 수직 연결과, 같은 노드 안 또는 서로 다른 노드 사이의 파드 연결(`conntrack` NAT, 5-tuple, TCP 순서 번호)인 수평 연결을 계산한다.
4. **결과 저장 (`sdk/storage/`, `schema*.sql`)**: 큰 JSON 원문과 바이트 조각은 `details/records/*.jsonl`에 쓰고, 그 위치와 SHA-256만 `record_refs` 표에 기록한 뒤 검색용 핵심 정보만 `analysis.db`(Schema v4)에 넣는다. 다중 노드 입력이면 노드별 결과를 각각 분석한 다음 루트 `analysis.db` 하나로 합친다.
5. **질의 계층 (`sdk/query/`)**: 저장된 DB와 레코드에서 파드 목록·상세, 프로세스 트리, 네트워크, 파일, 타임라인, 런타임 객체·코드를 읽어 구조화된 `QueryResult`로 만든다.
6. **화면 출력 (`presentation/`)**: 4단계 실시간 진행 화면(`INPUT_VALIDATION` → `KERNEL_ANALYSIS` → `RUNTIME_ANALYSIS` → `INDEXING_AND_CORRELATION`), 완료 후 간결한 노드별 파드 요약, 터미널 색 대비, 표준 라이브러리 노이즈 자동 숨김(`--all`로 해제), 제어 문자 이스케이프(`safe_text`)를 적용해 사람이 읽기 쉬운 표나 JSON(`--json`)으로 출력한다.

---

## 2. 디렉터리 및 파일별 역할 전체 목록

### 2.1 Rust 네이티브 가속 계층 (`native/`)

- [`native/Cargo.toml`](../native/Cargo.toml): PyO3 기반 `_native` 확장 모듈 설정(`cdylib`).
- [`native/src/lib.rs`](../native/src/lib.rs):
  - `Capture`: LiME 덤프와 `ranges.jsonl`을 메모리 맵·파일 읽기로 열어 물리 주소 범위(`spans`, `read`)를 조회한다. `scan_u64_slots`로 8바이트 포인터 값을 빠르게 훑는다.
  - `PageTable`: `CR3`/`PGD`(페이지 표 시작 물리 주소)와 단계 수(4단계 또는 5단계 LA57)를 받아 가상 주소를 물리 주소로 변환(`translate`)하고 연속 구간을 읽는다(`read`, `evidence`, `evidence_record`). 실패 구간은 0으로 채우지 않고 누락 구간 목록으로 분리한다.

### 2.2 통합 CLI·SDK·화면 출력 (`src/memory_analyzer/`)

| 영역 | 파일 | 역할 |
|---|---|---|
| 진입점 | `cli.py` | `analyze`, `show`, `inspect`, `read-memory` 인자 파싱과 실행 라우팅 (`diagnostics`/`artifacts` 등 내부 점검 명령은 `--help`에서 숨김) |
| 계약·공통 | `sdk/contracts.py` | `AnalysisRequest`, `QueryFilter`, `ReadRequest`, `QueryResult` 등 데이터 모델 (`verify_hashes=False`, `show_all=False` 기본값) |
| | `sdk/engine_contracts.py` | 커널·런타임 엔진이 SDK에 결과를 전달할 때 지키는 배치·레코드 규격 |
| | `sdk/net.py` | IPv4-mapped IPv6 정규화(`normalize_ip`), 리눅스 TCP 상태 정규화(`normalize_tcp_state`), `/var/log/pods`·kubelet 경로 파싱(`parse_pod_log_or_kubelet_path`), 가상 파일시스템 판별(`is_pseudo_fs_path`), `CAPTURE_UTC`·`KERN_BOOT_NS` 시간창 포맷(`format_capture_window`) |
| | `sdk/inspect.py`, `sdk/pods.py`, `sdk/recovery.py`, `sdk/util.py` | 비분석 런타임 식별(`inspect`), CRI/파드 연결 보조, 파일 본문 `--save-to` 복원, `SDKError`·원자적 JSON 쓰기 |
| 입력 검증 | `sdk/ingest/context.py`, `validate.py` | 입력 경로 확인, 노드·부팅 ID·프로세스 시작 시각 검사, 다중 노드 경로 묶음 검증 |
| 메모리 읽기 | `sdk/memory/` (`native_backend.py`, `lime_reader.py`, `core_reader.py`, `elf_backend.py`, `kernel_translator.py`, `physical_io.py`, `read_api.py`, `saved_read.py`) | Rust `_native` 우선 로드(미설치 시 Python 대체 및 기록), Core 세그먼트 읽기, x86-64 커널/유저 페이지 테이블 변환, `read-memory` 추가 읽기 |
| 런타임 연결 | `sdk/integrations/identify.py` | ELF Core 이미지 경로·심볼·문자열을 검사해 `go`, `rust`, `native`(C/C++)를 고르고, `python`·`nodejs`·`jvm`·`dotnet` 등 관리형 런타임은 `unsupported`로 분류 |
| | `sdk/integrations/dispatch.py` | 식별 결과에 따라 `go_runtime`, `rust_runtime`, `native_runtime` 어댑터를 고르고, 대상이 여러 개이면 작업자 프로세스 풀(`ProcessPoolExecutor`)로 병렬 실행하며 `unsupported`는 `unsupported_runtime.py`로 라우팅 |
| | `sdk/integrations/{go,rust,native}_runtime/` | 각 언어 분석기 실행, 결과 JSON/배치 변환(`projection.py`), Go 전달 규약(`delivery.py`) |
| | `sdk/integrations/unsupported_runtime.py` | 미지원 런타임(Python 등)에 대해 `unsupported` 상태 기록만 남기고 C 인터프리터를 앱 코드로 잘못 분석하지 않게 차단 |
| 실행 관리 | `sdk/runner/pipeline.py` | 단일 노드 전체 파이프라인 오케스트레이션 (입력 검증·커널·런타임·색인 단계 진행 이벤트 송출) |
| | `sdk/runner/cluster_pipeline.py` | 다중 노드(`--kernel-dump` 여러 개) 병렬 노드 분석 실행 후 각 노드 DB(`processes`, `process_sections`, `file_records`, `code_ranges`, `socket_owners`, K8s 표 등)를 루트 `analysis.db`로 병합하고 클러스터 수평 상관 호출 |
| | `sdk/runner/` (`kernel_worker.py`, `kernel_adapter.py`, `runtime_adapter.py`, `engine_worker.py`, `scheduler.py`, `process_control.py`, `windows_job.py`) | 커널·런타임 작업을 타임아웃(`--timeout`)과 함께 안전하게 별도 프로세스로 실행·모니터링 (Windows Job Object 지원) |
| 저장소 | `sdk/storage/` (`schema.sql`, `schema_v2.sql`, `schema_v4.sql`, `writer.py`, `records.py`, `batch_validation.py`, `indexer.py`, `pod_inventory.py`, `cri.py`, `cri_mapping.py`, `catalog.py`) | SQLite v1/v2/v4 스키마 관리, 레코드 파일(JSONL) 저장과 검증, 커널/네트워크/VFS/SLAB 색인(`indexer.py`), 파드 상태(`target`/`active`/`dead`) 도출(`pod_inventory.py`) |
| 질의 | `sdk/query/reader.py` | `ResultReader`: DB 열기, 스키마 버전 검사(v4/v2/v1), `summary()`의 파드 상태 집계(`k8s_counts`) 및 노드별 요약(`node_pod_overview`) 생성 |
| | `sdk/query/pods.py` | `query_pods`, `query_pod_detail`: `--state`·`--node` 필터 상태 추적, `fields_json` SLAB 생존표·`slab.json` 잔존 경로·`in_memory_runtime` 하이라이트·수평 관계 집계 |
| | `sdk/query/k8s_views.py` | `query_nodes`, `query_between`, `query_net`, `query_files`, `query_timeline` (`--limit`/`--offset`, 5초 버스트 접기·부팅 노이즈 필터링, Schema v2 열 호환 및 `--all` 지원) |
| | `sdk/query/cluster.py` | 노드 간 3단계 네트워크 상관(`tier1_exact_5tuple`, `tier2_conntrack_dnat`, `tier3_timewait_seq_match`) |
| | `sdk/query/browse.py` | 기본 `show`의 `k8s_overview`, Schema v1/v2/v4 호환 `processes`(`--tree`), `process`, `code`, `objects`(`view_id` 문자열 매핑 포함), `find`, `address` 조회 |
| | `sdk/query/runtime_views.py` | Go/Rust/C++ 보일러플레이트(표준 라이브러리 트레이트·mangled `St*`·빈 문자열·Go 기본형/포인터·Go 비패키지 스텁) 판별, Go 구조체 멤버(`fields.members`), Rust `Child`/`Mutex<String>`/`fmt::Arguments`, C++ 힙 포인터 문자열(`contents.pointers[].text`) 인라인 요약, 파드 상세용 인메모리 하이라이트 추출 |
| | `sdk/query/` (`goroutines.py`, `cri.py`, `cri_summary.py`, `recovery.py`, `runtime_summary.py`) | 고루틴 상세 조회, CRI 기록 조회, 파일 저장 미리보기, 런타임 요약 |
| 화면 출력 | `presentation/terminal.py` | 색상 팔레트(`section_title` bold `1;97`, 상태 배지), 터미널 제어 문자 이스케이프(`safe_text`), 4단계 라이브 진행 표시(`ProgressDisplay`: TTY 다중 줄 갱신 / 비TTY 마일스톤·10초 주기 요약) |
| | `presentation/renderers.py` | `analyze` 완료 요약(`ANALYSIS FINISHED`, 노드별 `[TARGET]`/`[ACTIVE]`/`[DEAD]` 파드 요약), `table`(하늘색 `cyan` 열 제목), `render_process_tree`, 일반 조회 디스패치 |
| | `presentation/pods.py`, `cluster.py`, `browse.py`, `inspect.py`, `recovery.py` | 파드 목록·상세(`IN_MEMORY_RUNTIME`, `SLAB_RESIDUAL_PATHS`), 클러스터 표, `k8s_overview`, 파일 복원, `inspect` 출력 |

### 2.3 커널 분석기 (`src/kernel_analyzer/`)

- **`relations/`**: 살아 있는 프로세스·스레드(`process_identity.py`, `process_execution.py`), 열린 FD(`process_files.py`, `fd_records.py`), VMA(`vma_records.py`), `cgroup`과 파드/컨테이너 ID 추출(`CgroupReader`), 시스템 콜·인자 카탈로그(`syscall_catalog.py`), 가상 파일시스템 `dcache`(`vfs_dcache.py`), 전체 파이프라인(`analysis_pipeline.py`).
- **`slab/`**:
  - `scanner.py`: 커널 `task_struct`·`nsproxy`·`dentry`·`kernfs_node_cache` SLAB 캐시 스캔, 종료된 파드(`EXIT_DEAD`/잔존 경로)와 컨테이너 이름 복원.
  - `vfs_residuals.py`: 수집 정책(`capture_policy`) 판별, `dentry`/`tmpfs`/page-cache 잔존 파일 중 가상 파일시스템을 제외한 포렌식 파일 선별.
- **`network/`**: 소켓 목록·상태·`sk_buff` 미소비 수신/송신 버퍼(`socket_queues.py`, `kernel_protocols.py`, `scan.py`), `conntrack` NAT 표 및 `TIME_WAIT` 소켓 복원, 패킷 링(`packet_ring.py`), gRPC/CRI/TLS/Netlink/터미널(`terminal.py`) 복원.
- **`recovery/`**: `page_cache.py`, `file_process_links.py`, `mapped_file_recovery.py`, `recover_files.py`, `verification.py`로 캐시된 파일 조각을 찾아 크기와 범위를 계산하고 `--save-to` 요청 시 실제 바이트를 저장.
- **`forensics/`**: 특정 대상 프로세스의 `argv`/`environ`/메모리(`process_peek.py`), `memfd`(`memfd.py`), 네임스페이스·권한(`isolation.py`), 실행 코드 VMA(`code.py`).
- **`system/printk.py`**: 커널 링 버퍼 메시지(`seq`, `ts_nsec`, 본문)를 읽어 OOM Kill·컨테이너 종료·시스템 이벤트를 복원.
- **`runtime_bridge/`**: 커널이 수집한 PID·실행 파일·메모리 영역 정보를 런타임 분석기와 연결하는 브리지(Go·Rust·Native 지원).
- **`common/`**: `ISF` JSON 파서(`isf.py`), LiME/Core 읽기(`capture.py`, `core_reader.py`), 리눅스 상수(`linux.py`), 출처·증거 모델(`provenance.py`, `output.py`).

### 2.4 언어별 런타임 분석기 (`src/*_runtime_analyzer/`)

- **Go (`src/go_runtime_analyzer/`)**:
  - `memory_input/`: `ELF Core` 파싱, Go `buildinfo`·버전 문자열 읽기(`buildinfo.py`).
  - `runtime_metadata/`: Go `moduledata` 및 `pcHeader`/`pclntab` 스캔으로 전체 함수·파일·줄 번호 표 복원.
  - `runtime_state/`: `runtime.allgs`·`g` 구조체로 고루틴 상태·대기 사유(`waitreason`)·스택 프레임 복원(`goroutines.py`), 채널(`channels.py`), 맵(`maps.py`), 힙·루트 포인터(`heap.py`, `roots.py`), 타입 메타데이터(`types.py`).
  - `code_reconstruction/`: `x86-64` 명령어 디코딩 → 제어 흐름 그래프(`cfg.py`) → 데이터 흐름·`SSA`(`data_flow/`) → 호출 문맥 요약(`call_context/`) → Go 특화 의사코드(`go_pseudocode/`).
  - `artifact_extraction/`: URL·환경변수·문자열 등 포렌식 단서 추출.
- **Rust (`src/rust_runtime_analyzer/`)**:
  - `memory_input/`: `rustc` 툴체인·커밋·릴리스 버전 판별(`toolchain.py`, `releases.py`), Core 세그먼트 세션.
  - `runtime_metadata/`: 프로파일 데이터·심볼·타입 적용 범위(`type_scope`) 메타데이터 관리.
  - `runtime_state/`: 힙·전역·스택에서 `alloc::string::String`(포인터+용량+길이 검증 뒤 UTF-8 원문 디코딩), `Vec`, `Option`/`Result`, `std::process::Child`(범위 검증된 FD와 `pidfd_raw`/`stdin_raw` 원시값 보존), `Mutex<String>`·`Arc<Mutex<String>>`(잠금/오염 상태를 단정하지 않고 `unknown`으로 기록), 버전별 `core::fmt::Arguments`(`scan_format_objects`, `allow_static_only=False`로 0-인자 정적 조각 오탐 차단) 객체(`objects.py`)와 `Tokio` 비동기 태스크(`tasks.py`: `task_id`, 상태 플래그, `poll` 함수 이름, 미래 구조체 바이트·포함 문자열)를 추출.
  - `code_reconstruction/`, `artifact_extraction/`: `rustc` 릴리스별 `format_family`(`1.88.0..1.92.0` `pieces` vs `1.93.1..1.99.1` 압축 `template`)에 맞춘 `_decode_template`·UTF-8 문자열 리터럴 복원 및 환경변수 단서 추출.
- **Native C·C++ (`src/native_runtime_analyzer/`)**:
  - `runtime_metadata/`: `ELF` `.dynsym`/`.eh_frame`/`RTTI` 심볼·C++/Rust 이름 복원(`demangle.py`), 스택 되감기(`unwind.py`).
  - `runtime_state/`: 스레드별 레지스터·콜스택·시스템 콜(`threads.py`), glibc `tcache`/chunk 힙 탐색(`heap_glibc.py`: 리눅스 glibc Safe-Linking `ptr ^ (addr >> 12)` 복호화), C++ 가상 함수 표(`vtable`)와 `RTTI` 기반 객체 후보 식별(`native_state.py`).
  - `code_reconstruction/`: `x86-64` 디코딩(`decode.py`), 함수 경계 탐색(`discover.py`), `CFG`(`cfg.py`), 데이터 흐름(`dataflow.py`), IR/의사코드 생성(`lift.py`, `pseudocode.py`).
  - `artifact_extraction/`: 환경변수·URL·단서 문자열 추출(`extract.py`, `process_strings.py`).

---

## 3. 핵심 설계 원리와 이유 (어떻게, 왜 이렇게 구현했는가)

### 3.1 왜 Rust PyO3 가속기와 지연 레코드 파일을 쓰는가

커널 페이지 테이블 변환, `task_struct`/`dentry` 리스트 추적, 포인터 스캔은 1GB 이상 덤프에서 수백만 번 일어난다. 이를 순수 Python 바이트 읽기로 처리하면 분석이 매우 느려진다. `native/src/lib.rs`의 `Capture`와 `PageTable`은 물리 주소 범위 매핑과 다단계 페이지 테이블 해석을 Rust 네이티브 코드로 실행하고, `glibc` 힙 스캔이나 대량 포인터 탐색은 `scan_u64_slots`로 한 번에 처리해 속도를 높인다.

분석 결과 중 함수 의사코드, 힙 객체 상세 JSON, 원시 바이트처럼 크기가 큰 자료를 모두 SQLite 셀에 넣으면 DB 파일이 비대해지고 검색이 느려진다. 그래서 `sdk/storage/records.py`는 상세 데이터를 `details/records/*.jsonl`에 순서대로 기록하고, `analysis.db`의 `record_refs` 표에는 `(path, byte_offset, byte_length, sha256)`만 저장해 필요할 때 그 위치만 바로 읽는다.

### 3.2 해시 검증 기본 비활성화 이유

`AnalysisRequest.verify_hashes`의 기본값은 `False`다. 수 GB짜리 LiME 파일과 Core 파일 전체를 분석 전후로 매번 SHA-256 해싱하면 실제 분석보다 디스크 I/O 대기 시간이 더 길어지기 때문이다. 무결성 대조가 꼭 필요한 검증 상황에서는 `verify_hashes=True`로 켤 수 있고, 일반 포렌식 워크플로에서는 즉시 메모리 파싱에 집중한다.

### 3.3 살아 있는 목록에서 사라진 종료 파드(`Dead Pod`) 복구 원리

컨테이너나 파드가 종료(또는 OOM Kill)되면 커널은 프로세스 연결 리스트(`init_task -> tasks`)에서 해당 프로세스를 지우고 메모리 페이지를 회수할 준비를 한다. 이 때문에 일반 `ps`나 `kubectl`은 물론이고 단순 `init_task` 순회 도구에서도 종료된 파드는 보이지 않는다.

`kernel_analyzer/slab/scanner.py`는 다음 두 단계로 흔적을 복원한다.

1. **`task_struct` 및 `nsproxy` SLAB 스캔**: 커널이 할당했던 SLAB 페이지를 훑어 해제 직후 아직 덮어써지지 않은 `task_struct` 후보(`comm`, `pid`, `exit_code`, `start_boottime_ns`, `cgroups`)를 찾고, 어느 필드(`pid`, `cgroups`, `nsproxy`, `mm`)가 살아 있고 어느 필드가 0으로 지워졌는지(`INTACT` vs `ZEROED`) 필드별로 판정한다.
2. **`dentry` 및 `kernfs_node_cache` 경로 복원**: 프로세스 `task_struct`가 완전히 덮어써진 뒤에도, 커널 파일 이름 캐시(`dentry`)에는 파드 로그 경로(`/var/log/pods/<ns>_<name>_<uid>/<container>/0.log`)나 `kubelet` 경로(`/var/lib/kubelet/pods/<uid>/containers/<container>/...`)가 남고, `cgroup` 디렉터리 캐시(`kernfs_node_cache`)에는 `kubepods-...-pod<uid>.slice` 구조체가 남는다. 특히 리눅스 7.0 커널부터는 `kernfs_node`의 부모 포인터 필드 이름이 `parent`에서 `__parent`로 바뀐 경우가 있어, `scanner.py`는 `parent`와 `__parent`를 모두 검사해 부모 경로를 끝까지 조립한다.

복원된 경로는 하드코딩 없이 `sdk/net.py`의 `parse_pod_log_or_kubelet_path`로 파싱해 `pod_inventory.py`에서 `state='dead'` 파드와 `SLAB_RESIDUAL` 컨테이너 항목으로 자동 승격된다.

### 3.4 왜 CPython(인터프리터)을 빼고 Go·Rust·Native에 집중하는가

`kkudrok`은 컴파일된 실행 파일의 메모리 구조와 기계어·런타임 구조체를 직접 해석하는 도구다. 과거 실험했던 `cpython_runtime_analyzer`는 제거되었으며, 현재 `sdk/integrations/identify.py`는 `/usr/bin/python*`·`libpython*`·`node`·`java`·`dotnet` 이미지를 만나면 `unsupported`로 분류한다.

이렇게 구분한 이유는 **정확성** 때문이다. `python3` 프로세스를 `native` 분석기로 넘기면 파이썬 스크립트 변수나 호출이 아니라 파이썬 C 인터프리터 자체 함수(`PyEval_EvalFrameDefault` 등)만 잔뜩 출력되어 분석가가 실제 실행 내용을 오해하기 쉽다. 지원 범위를 **Go**, **Rust**, **Native(C·C++)**로 명확히 제한하고 미지원은 `unsupported`로 정직하게 표시한다.

### 3.5 무손실 분석 성능·용량 최적화와 표준 라이브러리 노이즈 분리

Go 바이너리는 함수 수천 개와 고루틴 수십 개가 기본 런타임(`runtime.*`, `net/http.*`, `sync.*`)과 함께 들어 있고, Rust·C++ 바이너리도 `core::*`, `alloc::*`, `std::*`, `tokio::runtime::*` 코드가 대부분을 차지한다. 또한 커널 메모리에서 수많은 매핑/페이지 캐시 파일을 검사하거나 여러 대상·노드를 순차 처리하면 시간과 중간 JSON 출력량이 급격히 늘어난다.

- **분석 속도 및 디스크 사용량 최적화 (SQLite 포렌식 근거 무손실)**:
  - **런타임·병렬화**: Go SSA 값 ID 접두사 재사용(`_id_prefix`) 및 변경 블록 호출자(`dirty`)만 재계산(`solver.py`), Native Capstone 레지스터 이름·정규화 캐시(`decode.py`), 다중 런타임 대상 `ProcessPoolExecutor` 병렬 실행(`dispatch.py`), 다중 노드 병렬 분석(`cluster_pipeline.py`)으로 CPU 유휴 시간을 줄였다.
  - **메모리·심볼 재사용**: `DumpCase`·`SparseLime`·`ISF` 파싱 결과의 프로세스 내 캐시 재사용과 커널 `relations.json`·캐시 디렉터리(`KERNEL_ANALYZER_CACHE_DIR`) 공유로 동일 덤프의 중복 검증·스캔을 없앴다.
  - **커널 파일 카탈로그 `scan_only` 최적화**: 기본 `analyze` 실행에서는 비어 있는 inode별 JSON(`report.json`), 거대한 `pte-evidence.jsonl`, 미내보내기 `folios` 상세 목록을 디스크에 쏟지 않고, 상위 페이지 테이블 미매핑(`_NonPresentUpperPTE`) 구간은 하위 4KiB 루프 없이 건너뛰며 `PageWalker` 16 MiB LRU 캐시로 공유 물리 페이지를 재사용한다. SQLite `file_records`·`kernel_files_dcache`·`vfs_residual_files`와 `recovery` 본문 메타데이터는 그대로 남으므로 `show files <ID> --save-to` 복구는 똑같이 동작한다.
- **표준 라이브러리 필터링과 구버전 스키마 호환 (`sdk/query/runtime_views.py`, `browse.py`, `k8s_views.py`)**: `is_boilerplate_symbol()`과 `summarize_runtime_object()`는 기본 조회(`show code`, `show objects`, `show pod`)에서 표준 라이브러리 보일러플레이트(Go 스텁·빈 문자열·기본형 포인터, Rust `core::`/`alloc::` 트레이트 구현체, C++ mangled `St*` 표준 객체)를 숨기고 사용자 코드와 의미 있는 값만 우선 보여 준다. 반면 `fields.value`/`fields.text` 문자열, `build_view_text_map()`으로 연결한 Go 구조체 멤버(`fields.members`), C++ 객체 포인터가 가리키는 힙 문자열(`contents.pointers[].text`)처럼 복원 가치가 큰 값은 숨기지 않고 `VALUE / SUMMARY` 열에 바로 표시한다. 숨겨진 개수는 화면에 함께 알리며 `--all` 옵션으로 전체를 다시 볼 수 있다. 또한 Schema v1·v2 번들에서도 `processes`·`kernel_fds` 컬럼 유무를 확인해 `show objects`, `show code`, `show files`, `show timeline`, `show processes --tree`가 오류 없이 동작한다.

### 3.6 쿠버네티스 파드 상태 판정·오귀속 방지·다중 노드 연결 규칙

1. **파드 3가지 상태 (`pod_inventory.py`)**:
   - `target`: 분석 입력에 해당 파드의 `PodDump` Core가 포함된 파드.
   - `active`: `PodDump`는 없지만 커널 메모리에서 살아 있는 프로세스·네임스페이스로 확인된 파드.
   - `dead`: 살아 있는 프로세스는 없고, `slab_dead_tasks` 또는 `dentry`/`kernfs` SLAB 잔존 경로에서만 복구된 종료 파드.
2. **오귀속 방지**: `hostNetwork: true`인 파드는 `uts_namespace` 호스트 이름이 노드 이름과 같아 일반 호스트 프로세스가 파드로 잘못 묶일 수 있다. `pod_inventory.py`는 노드 호스트 이름과 같은 `uts` 일치를 자동 파드 매핑 근거에서 제외한다.
3. **다중 노드 병합 (`cluster_pipeline.py`)**: `--kernel-dump`를 여러 번 주면 노드별 하위 폴더에 각각 분석한 뒤, 루트 `analysis.db`로 `processes`, `process_sections`, `file_records`, `code_ranges`, `socket_owners`까지 빠짐없이 병합한다. 그래서 통합 결과 폴더에서도 `show process <PID>`, `show processes --tree`, `show sockets`, `show pod <UID>`가 단일 노드와 똑같이 동작한다.
4. **수평 관계 3단계 (`cluster.py`)**:
   - `tier1_exact_5tuple`: 두 노드 소켓의 `(프로토콜, 출발지 IP:포트, 목적지 IP:포트)`가 정확히 맞물림.
   - `tier2_conntrack_dnat`: 클라이언트는 쿠버네티스 Service VIP로 보냈고, 커널 `conntrack` 표에 VIP가 목적지 파드 IP로 바뀐 NAT 기록이 있음.
   - `tier3_timewait_seq_match`: 한쪽이 닫힌 뒤 `TIME_WAIT` 상태의 `tw_rcv_nxt`/`tw_snd_nxt` 순서 번호와 상대 소켓의 순서 번호가 맞물림.
   - 어떤 경우든 연결 사실과 근거(`basis`), 관측 시각 도메인, 신뢰도만 보여 주며 이를 공격 경로나 침해 확정으로 표현하지 않는다.

### 3.7 CLI 출력 설계: 시각 계층, 타임라인 정리, 원문 보존

- **기본 `show --out <DIR>`**: 단순 프로세스 목록(`pslist`) 대신 클러스터 노드 요약, 파드 인벤토리(`target`/`active`/`dead`), 각 파드의 워크로드와 메모리 전용 신호(`PodDump`, `unread_sock`, `unlinked/memfd`, `SLAB_RESIDUAL`), 수평 네트워크 연결 요약(`k8s_overview`)을 먼저 보여 준다.
- **필터 상태 표시와 제목 대비**: `show pods --state dead`처럼 필터를 줬을 때는 무의미한 `target=0 · active=0`을 찍지 않고 `matched=N (state=dead)`만 보여 준다. 섹션 제목(`[...]`)은 굵은 밝은 흰색(`1;97`), 표 열 제목은 청록색(`cyan`)으로 구분한다.
- **`analyze` 진행 및 완료 출력**: 실행 중에는 `[INPUT_VALIDATION]` → `[KERNEL_ANALYSIS]`(노드별 커널 분석 진행 상태·경과 시간) → `[RUNTIME_ANALYSIS]`(`Node -> Pod -> Container -> Process` 런타임 식별·진행) → `[INDEXING_AND_CORRELATION]` 4단계로 현재 작업을 실시간 표시한다(비TTY 환경에서는 단계별 마일스톤과 10초 주기 요약 출력). 상태 표시는 `[+]` 완료(오류 없는 부분 완료 포함), `[-]` 미지원·식별 전용(`identified only` / `unsupported`), `[!]` 일부 오류 포함 완료, `[x]` 실패를 뜻한다. 분석이 끝나면 긴 상세 트리 대신 전체 소요 시간, 결과 폴더, 파드 상태 합계(`Pods: target=... · active=... · dead=...`), 노드별 `[TARGET]`(전체)과 `[ACTIVE]`/`[DEAD]`(최대 4개 + 초과 개수) 요약만 간결하게 보여 준다. 세부 정보는 `show`, `show pods`, `show pod <UID>`로 이어서 조회한다.
- **프로세스 트리 (`show processes --tree`)**: `reader.py`와 `renderers.py`의 `render_process_tree`가 v4 `analysis.db`에서 직접 `Node -> Pod` 묶음과 `ppid` 부모-자식 연결을 계산해 그린다.
- **타임라인 (`show timeline`)**: 노드별 `KERN_BOOT_NS(<node>)`와 `CAPTURE_UTC`를 섞지 않는다. 기본 모드에서는 의미 없는 부팅 시점 잡음을 거르고 5초 안에 같은 종류가 몰린 이벤트를 묶어 핵심 흐름만 보여 주며, `--all`로 전체 원본 이벤트를 볼 수 있다.
- **원문 무마스킹 + 제어 문자 안전 출력**: 포렌식 분석가가 환경변수(`environ`), 실행 인자(`argv`), 소켓/파일 복구 바이트 안의 비밀키·토큰·명령 문자열을 그대로 읽어야 하므로 값을 가리지 않고 원문 그대로 출력한다. 다만 터미널 화면을 깨뜨리거나 속일 수 있는 제어 문자(`\x1b`, `\r`, `\n`, 방향 제어 문자 등)는 `safe_text()`가 `\x1b` 형태 문자열로 바꿔 출력한다.

---

## 4. SQLite 스키마 v4 구조 요약

`analysis.db`의 전체 표 구조는 `schema.sql`(v1), `schema_v2.sql`(v2), `schema_v4.sql`(v4)로 누적 정의된다.

- **실행·입력 메타데이터**: `analysis_runs`, `inputs`, `engine_runs`, `storage_state`, `diagnostics`, `artifacts`, `memory_reads`, `record_refs`, `blob_refs`.
- **프로세스·자원·커널**: `processes`(다중 노드 병합 시 `node_name`, `container_name`, `runtime_kind`, `runtime_version` 포함), `process_sections`, `kernel_fds`, `kernel_threads`, `kernel_files_dcache`, `file_records`, `kernel_sockets`, `socket_owners`, `kernel_printk`, `resources`, `resource_owners`, `cri_observations`, `cri_pod_links`, `cri_pod_metadata`.
- **런타임 분석**: `code_units`, `code_ranges`, `code_representations`, `runtime_objects`, `goroutines`, `target_observations`, `evidence_links`, `capabilities`.
- **쿠버네티스·메모리 포렌식 확장(v4)**:
  - `capture_nodes`: 노드별 커널 릴리스, `boot_id`, 수집 정책, 시작/종료 시각, 통합 대상 하위 폴더.
  - `pod_inventory`: 노드·Pod UID별 상태(`target`/`active`/`dead`), 샌드박스 상태, `pause_pid`, 종료 사유, 근거, 신뢰도.
  - `slab_dead_tasks`: SLAB에서 복구한 종료 프로세스, `pod_uid`, `container_id`, `fields_json`(필드별 생존 여부).
  - `slab_namespaces`: 커널 `nsproxy`·`uts_namespace` 스캔 결과.
  - `vfs_residual_files`: 삭제 열린 파일(`UNLINKED_OPEN`), `tmpfs`/page-cache/SLAB `dentry`/`kernfs` 잔존 파일과 미리보기.
  - `conntrack_entries`: NAT `orig` ↔ `reply` 변환 5-tuple과 주소.
  - `kernel_socket_states`: `rcv_nxt`, `copied_seq`, 미수신 바이트(`receive_unread_bytes`), 페이로드 미리보기.
  - `tcp_timewait_states`: 종료 직후 `TIME_WAIT` 소켓의 IP/포트/`netns` 및 TCP 순서 번호.
  - `horizontal_relations`: 같은 노드 자원 공유 및 다른 노드 간 3단계 네트워크 관계.
  - `timeline_events`: 시간 도메인(`CAPTURE_UTC` / `KERN_BOOT_NS`)이 분리된 통합 타임라인 원천 이벤트.

---

## 5. CLI 명령 전체 안내

| 분류 | 명령 | 설명 |
|---|---|---|
| 실행 | `kkudrok analyze --kernel-dump ... --pod-manifest ... --isf ... --out ...` | 단일 또는 다중(`--kernel-dump`/`--pod-manifest` 반복) 노드 커널+런타임 분석 실행 (`--quiet`, `--timeout` 지원) |
| 사전 식별 | `kkudrok inspect --pod-manifest ... [--json]` | 전체 분석 전에 `PodDump` Core별 런타임(Go/Rust/C·C++/unsupported)만 빠르게 식별 |
| 추가 읽기 | `kkudrok read-memory --out ... --input-id ... --space ... --address ... --size ...` | 저장되지 않은 물리/커널/프로세스 가상 메모리 구간을 원본 덤프에서 추가로 읽어 저장 |
| 기본 개요 | `kkudrok show --out <DIR>` | 쿠버네티스 & 메모리 포렌식 종합 개요(`CLUSTER & MEMORY OVERVIEW`, `POD_OVERVIEW`, 수평 관계) |
| 파드 중심 | `kkudrok show pods [--state target\|active\|dead] [--node ...] [--out <DIR>]` | 전체 노드에서 복구된 파드 목록 및 상태 필터 조회 |
| | `kkudrok show pod <UID\|ns/name> [--detail] [--out <DIR>]` | 파드 1개의 수직 구조(`CONTAINERS & PROCESSES`, `SLAB_RESIDUAL_PATHS`, `SLAB_TASK_STRUCT_SURVIVAL`, `IN_MEMORY_RUNTIME`, `SOCKET_QUEUES_AND_TIMEWAIT`, `argv`/`env`)와 수평 관계 |
| 클러스터·통신 | `kkudrok show nodes --out <DIR>` | 노드별 커널, 수집 정책, 파드/프로세스 수, 수집 시간창 |
| | `kkudrok show cluster [<dir1> <dir2> ...] [--out <DIR>]` | 저장된 다중 노드 요약 또는 개별 노드 분석 결과 폴더들을 즉석 비교 |
| | `kkudrok show between <podA> <podB> --out <DIR>` | 두 파드 사이의 네트워크·conntrack NAT·순서 번호·공유 자원 관계 |
| | `kkudrok show net [--uid ...] [--unconsumed-only] [--limit N] --out <DIR>` | 소켓 상태, `conntrack` NAT 표, `TIME_WAIT`, 읽지 않은 수신 버퍼 페이로드 |
| | `kkudrok show files [ID] [--uid ...] [--unlinked-only] [--memfd-only] [--limit N] [--save-to DIR --kernel-dump DIR] --out <DIR>` | 열린 파일, `UNLINKED`, `memfd`, VFS 잔존 파일 조회 및 본문 파일 저장 |
| | `kkudrok show timeline [--uid ...] [--node ...] [--all] [--limit N] --out <DIR>` | 노드별 부팅 시간과 UTC 수집 시간을 구분한 타임라인 (`--all`로 접힌 버스트 전부 출력) |
| 프로세스·코드 | `kkudrok show processes [--tree] [--pod-uid ...] [--container-id ...] [--pid ...] --out <DIR>` | 프로세스 목록 또는 `Node -> Pod -> PPID` 트리 |
| | `kkudrok show process <PID\|TARGET_ID> [섹션] [--detail] [--all] [--limit N] --out <DIR>` | 특정 프로세스의 `fd`, `fds`, `threads`, `sockets`, `memory`, `calls`, `ipc`, `network`, `identity`, `execution`, `isolation`, `memfd`, `terminal`, `code`, `objects`, `goroutines`, `frames`, `types`, `tasks` 조회 |
| | `kkudrok show goroutines [--status ...] [--goid ...] [--pid ...] [--limit N] --out <DIR>` | Go 고루틴 상태, 대기 이유, 최상위 함수 |
| | `kkudrok show objects [<ID>] [--all] [--limit N] --out <DIR>` | Go/Rust/C++ 런타임 객체와 디코딩된 문자열/요약 (`--all`로 표준 라이브러리 포함) |
| | `kkudrok show code [<ID> [pseudo\|asm\|source\|bytes\|bytecode\|evidence\|control_flow]] [--all] [--limit N] --out <DIR>` | 복원된 함수 목록 및 의사코드/어셈블리 상세 (`--all`로 표준 라이브러리 포함) |
| | `kkudrok show find <검색어> --out <DIR>` | 저장된 프로세스·파일·소켓·코드·문자열 통합 검색 |
| 기타·내부 | `show printk`, `show address`, `show summary` | 커널 로그, 특정 주소 읽기 내역, 실행 요약 |
| (숨김 명령) | `show diagnostics`, `show artifacts`, `show capabilities`, `show raw_pointer`, `show memory_reads`, `show resource` | `show --help`에서는 감추어져 있으나 디버깅·자동화를 위해 직접 호출 가능 |

---

## 6. 코드 수정 시 함께 고쳐야 할 파일 매핑표

기능을 수정한 뒤에는 아래 표를 확인해 관련 파일과 이 가이드의 해당 절을 함께 수정한다.

| 변경하려는 작업 | 함께 수정해야 하는 코드 파일 | 함께 수정할 문서 절 |
|---|---|---|
| 새 `show` 명령 또는 옵션 추가 | `cli.py` → `sdk/contracts.py`(`QueryFilter`) → `sdk/query/*` → `presentation/*` → `presentation/renderers.py` | 2.2절, 5장 CLI 명령 표 |
| 커널/SLAB 추출 항목 추가 | `kernel_analyzer/*` → `sdk/storage/schema_v4.sql` & `indexer.py` → `sdk/runner/cluster_pipeline.py` (병합 목록!) → `sdk/query/*` → `presentation/pods.py` | 2.3절, 3.3절, 4장 스키마 |
| 새 런타임 분석기·필터 추가 | `sdk/integrations/identify.py` → `sdk/integrations/dispatch.py` → `sdk/query/runtime_views.py` → `.github/workflows/tests.yml` (인라인 스모크) & 로컬 `tests/test_kkudrok_v4_integration.py` | 2.4절, 3.4절, 3.5절 |
| 파드 상태 판정·클러스터 상관 수정 | `sdk/storage/pod_inventory.py`, `sdk/query/cluster.py`, `sdk/net.py` | 3.6절 |
| 터미널 진행 표시·표시 스타일 수정 | `presentation/terminal.py`, `presentation/renderers.py`, `presentation/pods.py`, `presentation/browse.py` | 3.7절 |
