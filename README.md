# KKudroK

PodDump의 프로세스 메모리와 KernelDump의 커널 메모리를 함께 받아 분석하는 오프라인 도구입니다. 분석 결과를 저장한 뒤 필요한 프로세스·열린 파일·소켓·스레드·커널 로그를 찾아봅니다.

Python에서 공통 기능을 호출하는 SDK와 명령줄 도구인 CLI를 제공합니다. 커널 분석기와 런타임 분석기 세 개(Go, Rust, C·C++)를 함께 포함합니다. 기본 `runtime`은 Core마다 어떤 런타임인지 먼저 식별하고 그에 맞는 분석기를 실행합니다. 함수·의사코드, 객체, 스택을 저장하며 Go는 고루틴, Rust는 tokio 작업도 저장합니다. 지원 범위와 검증 근거는 [Go 런타임 통합](docs/go_runtime_integration.md)과 [Rust·C·C++ 런타임 통합](docs/native_rust_runtime_integration.md)에 있습니다. 분석하지 않고 식별만 하려면 `kkudrok inspect --pod-manifest manifest.json`을 사용합니다.

폴더 구조와 모든 구현 파일·원리·유지보수 규칙은 [전체 코드베이스 가이드](docs/CODEBASE_GUIDE.md)와 [구현 명세](docs/implementation_specification.md)에 있습니다. 코드를 수정할 때는 [전체 코드베이스 가이드](docs/CODEBASE_GUIDE.md)도 함께 갱신합니다. 외부 프로토콜 자료의 출처와 이용 조건은 [원래 고지](third_party_protocols.txt)와 `licenses/`에 보존합니다.

## 설치

[GitHub Release](https://github.com/KKudroK/kkudrok/releases)에는 기존 Windows x64용 배포본이 있습니다. 내장 Go 분석기를 사용하려면 이 브랜치에서 설치하거나 이 브랜치로 빌드한 wheel을 사용합니다. Python 3.11 이상이 설치된 Windows에서는 내려받은 wheel로 설치합니다.

```powershell
python -m pip install ./kkudrok-0.1.0-cp311-abi3-win_amd64.whl
kkudrok --help
```

Linux나 소스에서 설치할 때는 아래 빌드 도구도 준비합니다.

Python 3.11 이상을 사용합니다. 저장소에서 설치할 때는 Rust 도구인 `cargo`와 해당 OS의 C/C++ 링크 도구도 필요합니다. Windows에서는 MSVC Build Tools, Linux에서는 GCC 또는 Clang을 사용합니다. 이미 빌드된 wheel을 설치할 때는 Rust 컴파일러가 필요하지 않습니다.

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install .
.venv\Scripts\kkudrok.exe --help
```

Linux와 macOS에서는 `.venv/bin/python`, `.venv/bin/kkudrok`을 사용합니다. `python -m memory_analyzer`도 같은 명령을 실행합니다. 별도 서버·WSL·Docker·다른 분석기 저장소는 필요하지 않습니다. 코드·가상환경·입력을 C드라이브에 두면 D드라이브 없이 실행할 수 있습니다.

반복되는 메모리 읽기와 주소 계산은 Rust 확장을 자동으로 사용합니다. Python에서 Rust 함수를 부르는 연결에 PyO3를 사용합니다. 실제 사용 정보는 `show summary --json`의 기록에서 확인합니다. 설치 확인은 아래 명령으로 합니다. 전체 분석 비교와 파일별 역할은 [PyO3 구현·성능](docs/pyo3_acceleration.md)에 있습니다.

```powershell
.venv\Scripts\python.exe -c "from memory_analyzer.sdk.memory.native_backend import backend_info; print(backend_info())"
```

`selected: rust`, `optimized: True`이면 배포용 Rust 확장을 불러온 상태입니다. 실제 분석 호출 횟수는 분석 결과에 따로 남습니다. 확장 파일이 없는 소스 실행은 Python으로 동작하며 이유를 기록합니다. 깨진 확장이나 읽기 오류를 정상 실행으로 바꾸지 않습니다.

## CLI 표시

도움말·진행 단계·표 제목·상태 안내는 영어로 표시합니다. 입력 검사 뒤 런타임과 커널 작업을 함께 시작하고, 각각의 진행 상태를 표시합니다. 실행 중인 줄에는 움직이는 표시와 경과 시간이 나오며, 끝나면 실제 결과 개수와 저장 위치를 보여줍니다. 런타임 미지원과 미수집은 각각 지원 상태에 남깁니다.

```powershell
kkudrok --help
kkudrok show summary --out outputs/case_001 --color always
kkudrok show processes --out outputs/case_001 --color never
```

색은 `--color auto`가 기본이며 터미널에서는 켜고 파일로 넘길 때는 끕니다. `NO_COLOR` 환경변수도 따릅니다. `--color always`와 `never`로 직접 선택할 수 있습니다. 초록은 실행 종료·검증, 노랑은 미연결·미수집, 빨강은 실패를 나타냅니다. 화면의 `FINISHED`는 실행이 끝났다는 뜻입니다. 덤프에 없는 범위는 읽기 결과에서 `NOT CAPTURED`로 구분합니다. 기존 JSON의 `partial` 상태와 종료 코드는 자료 확보 범위를 기록하는 값으로 유지합니다. `--json`의 결과 출력에는 색 코드나 배너를 넣지 않습니다. `analyze --quiet`는 진행 로그를 끕니다.

실제 명령을 기준으로 한 파일·함수 호출 순서와 데이터 예시는 [analyze 실행 설명](docs/analyze_walkthrough.md)에 있습니다.

## 분석 실행

로컬 보관 입력은 `dumps/scenario_ghost_kernel_20261108/`과 `dumps/scenario_kforensics_20261107/`에 정리돼 있습니다. 둘 다 `kernel/`은 LiME와 수집 기록, `pod/`는 Core 5개와 manifest, `symbols/`는 해당 ISF입니다. 파일 목록과 해시는 각각의 `case.json`에 있습니다. 이 보관 입력은 자동 삭제하지 않습니다.

덤프와 분석 결과는 Git 저장소·Release에 포함하지 않습니다. 새로 내려받은 저장소에서는 직접 수집한 입력을 아래 구조에 맞춰 지정합니다.

저장소 폴더의 기존 가상환경에서 실행하는 짧은 예입니다. 결과 경로는 새 이름을 사용합니다.

```powershell
$case = "dumps/scenario_ghost_kernel_20261108"
.venv\Scripts\kkudrok.exe analyze `
  --kernel-dump "$case/kernel" --pod-manifest "$case/pod/manifest.json" `
  --isf "$case/symbols/isf.json" --out outputs/run_03
```

다음 입력을 모두 준비합니다. 커널 자료형과 이름의 위치를 설명하는 파일을 ISF라고 부릅니다.

```text
inputs/
  kernel/
    memory.lime
    ranges.jsonl
    manifest.json
  pod/
    manifest.json
    <pid>_<starttime>.core
  symbols/
    isf.json
```

```powershell
kkudrok analyze --kernel-dump inputs/kernel --isf inputs/symbols/isf.json --pod-manifest inputs/pod/manifest.json --pod-core-dir inputs/pod --out outputs/case_001
```

- 결과 경로는 아직 없는 폴더를 지정합니다. 기존 결과와 입력 폴더를 덮어쓰지 않습니다.
- 두 수집 도구의 schema 2 기록, 노드·부팅 정보, Core의 PID·프로세스 시작 시각과 수집 범위, 파일 해시를 검사합니다. ISF는 실제 덤프의 커널 초기 자료와 대조합니다.
- 수집 당시 Core 해시가 있으면 그 값도 대조합니다. 기록이 없으면 현재 해시를 기준으로 분석 전후 변경 여부를 확인하고 그 한계를 남깁니다.
- 완료 Core와 보존 조건을 만족하는 부분 Core를 받습니다. 실패한 프로세스 항목은 누락 기록으로 남깁니다. 같은 PID의 서로 다른 실행을 한 요청에 섞으면 거부합니다.
- `--pod-manifest`와 `--pod-core-dir`은 여러 번 지정할 수 있습니다. Core 폴더를 따로 두었다면 파일명이 유일해야 합니다.
- 분석 종류를 고르는 CLI 옵션은 없습니다. 런타임 단계와 커널의 관계·네트워크·파일·터미널·로그·프로세스 메모리 분석을 모두 실행합니다. 원하는 결과는 나중에 `show`에서 고릅니다. 런타임 단계는 분석기를 연결하기 전까지 `NOT CONNECTED`를 반환합니다.
- 파일 복구 목록과 printk 로그는 노드 전체 범위입니다. 나머지 상세 분석은 확인한 PodDump 프로세스를 대상으로 합니다. 파일의 복구 계획과 실제 저장된 본문은 구분합니다.
- `--timeout 600`으로 각 분석 작업의 제한 시간을 초 단위로 정합니다. 공통 입력 검사·주소 변환 준비·마지막 해시 검사의 제한 시간은 아닙니다. 중단·시간 초과·하위 분석 실패는 상태와 로그에 남습니다.

현재 해석 대상은 **Linux x86-64 메모리**이며 프로세스 시각 대조에는 `USER_HZ=100`을 사용합니다. 커널 구조와 확보 범위에 따라 일부 분석이 실패할 수 있습니다. Core와 커널 덤프는 각각의 수집 시각을 유지하며 같은 순간의 값이라고 가정하지 않습니다.

## 저장 결과 조회

기본 `show --out <폴더>`는 쿠버네티스와 메모리 포렌식 종합 개요(`CLUSTER & MEMORY OVERVIEW`, `POD_OVERVIEW`)를 보여 줍니다. 먼저 파드·노드·네트워크·프로세스 트리 명령으로 전체 맥락을 본 뒤 세부 프로세스와 런타임 객체·코드를 좁혀 들어갑니다. 출처를 따로 볼 때만 `--engine kernel|runtime|core`를 붙입니다.

```powershell
kkudrok show --out outputs/case_001
kkudrok show pods --out outputs/case_001
kkudrok show pods --state dead --out outputs/case_001
kkudrok show pod <POD_UID> --out outputs/case_001
kkudrok show processes --tree --out outputs/case_001
kkudrok show process 19902 --out outputs/case_001
kkudrok show process 19902 fd 3 --out outputs/case_001
kkudrok show find stealth --out outputs/case_001
kkudrok show objects --out outputs/case_001
kkudrok show code --out outputs/case_001
```

표준 라이브러리·보일러플레이트 함수/객체나 5초 내 연속 버스트 타임라인은 기본적으로 숨겨지며 `--all`을 붙이면 전체 목록을 볼 수 있습니다. `diagnostics`·`artifacts`·`capabilities` 같은 내부 점검 명령은 `show --help`에서 감추어져 있으나 필요 시 직접 호출할 수 있습니다.

목록의 자원·코드 ID를 `show resource <ID>`, `show code <ID>`에 넣으면 근거를 봅니다. 긴 내용은 `--json`으로 전체를 받습니다. 런타임 결과는 실제 지원 여부와 복원 상태를 표시합니다. 새 저장 규격은 2이며 기존 규격 1 결과도 자동 변경 없이 조회합니다. 저장 방식과 선택 이유는 [조회·저장 구조](docs/query_storage_design.md), 연결 규약은 [런타임 전달 규약](docs/runtime_contract.md), 비교 결과는 [검증 문서](docs/storage_validation.md)에 있습니다.

기존 목록 명령도 사용할 수 있습니다.

```powershell
kkudrok show summary --out outputs/case_001
kkudrok show processes --out outputs/case_001
kkudrok show processes --out outputs/case_001 --pid 18422 --tree
kkudrok show fds --out outputs/case_001 --pid 18422 --fd 3 --contents
kkudrok show sockets --out outputs/case_001 --protocol TCP --port 8080
kkudrok show files --out outputs/case_001 --path-contains .so --limit 50 --offset 0
kkudrok show files 4989 --out outputs/case_001 --save-to recovered/file_4989 --contents
kkudrok show threads --out outputs/case_001 --pid 18422 --detail
kkudrok show printk --out outputs/case_001 --limit 50
kkudrok show diagnostics --out outputs/case_001
kkudrok show artifacts --out outputs/case_001
kkudrok show goroutines --out outputs/case_001
```

FD는 프로세스가 연 파일이나 소켓에 붙인 번호입니다. 배열 순서가 아닌 실제 번호를 사용합니다. 같은 자원의 관측값이 다르면 해당 프로세스에서 읽은 값을 우선하며 원문 위치도 남깁니다. 소켓 목록은 각 분석기의 **관측 기록**이므로 같은 소켓이 여러 행에 나올 수 있습니다.

파일 저장 예시의 `4989`는 자기 결과의 목록 ID로 바꿉니다. `--save-to`는 확보한 조각을 새 폴더에 저장하고, 함께 지정한 `--contents`는 그 조각을 바로 보여 줍니다. 분석 DB는 바꾸지 않습니다. 빠진 범위와 출처는 저장 폴더의 `save-report.json`에 남습니다. 자세한 사용법은 [파일 본문 저장](docs/file_recovery.md)에 있습니다.

`--json`은 기계가 읽을 JSON, `--detail`은 상세 자료를 출력합니다. 일반 표의 긴 값은 화면에서 줄여 보입니다. `--limit` 기본값은 100, 최대는 10,000입니다. 전체 일치 수와 표시 수를 함께 제공합니다. 지원하지 않는 검색 조건은 오류로 알려줍니다.

`artifacts`에서 확인한 파일의 특정 부분을 조회할 수도 있습니다. JSON의 위치를 `/`로 구분하는 표기를 JSON Pointer라고 합니다.

```powershell
kkudrok show raw_pointer --out outputs/case_001 --detail-file details/core_metadata.json --pointer /processes --json
```

상세 파일은 결과 폴더 안의 등록된 파일만 읽고 저장한 해시와 대조합니다. CLI는 환경변수·인자·복구 바이트의 값을 자동으로 가리지 않습니다. 터미널 제어 문자는 실제 화면을 조작하지 못하게 안전하게 표시합니다. SDK의 구조화된 원문에는 분석 근거가 보존됩니다.

## 새로 메모리 읽기

아직 저장하지 않은 주소의 바이트를 `show`가 몰래 읽지는 않습니다. 원본을 다시 읽으려면 `read-memory`를 사용합니다. 원래 입력의 해시를 확인하고 바이트·출처 파일 위치·누락 사유를 결과에 추가합니다.

```powershell
kkudrok read-memory --out outputs/case_001 --input-id core:18422:98123 --space process_virtual --address 0x401000 --size 64
kkudrok show address --out outputs/case_001 --target-id 18422:98123 --va 0x401000 --size 64
kkudrok show address --out outputs/case_001 --input-id lime:primary --space user_virtual_via_kernel --pgd 0x123000 --va 0x401000 --size 64
kkudrok show memory_reads --out outputs/case_001 --detail
```

`core:<PID>:<시작 시각값>`은 `processes`의 대상 ID로 확인합니다. 커널 입력 ID는 `lime:primary`입니다. 주소 공간은 `physical`, `kernel_virtual`, `process_virtual`, `user_virtual_via_kernel`을 지원합니다. 마지막 방식은 검증한 페이지 표의 물리 시작 주소를 `--pgd`로 지정합니다. 한 번에 최대 16MiB를 읽습니다.

Core에 없는 바이트를 LiME로 자동 보충하지 않습니다. 다른 주소 공간은 별도 요청으로 읽습니다. 수집되지 않은 범위·페이지 표 미수집·현재 존재하지 않는 페이지를 구분하고 0으로 채우지 않습니다. `show address`는 앞서 저장한 동일 입력·주소 공간·주소·길이의 읽기 결과를 사용합니다. 사용자 페이지 표를 통한 읽기는 `--pgd`까지 같아야 합니다. 예시의 `0x123000`은 설명용 값이며 실제 읽기에 쓴 값을 지정해야 합니다. LiME 조회에는 PID/target-id를 함께 쓰지 않습니다. 페이지 표와 프로세스의 연결을 주소값만으로 추정하지 않습니다.

Python에서는 `from memory_analyzer.sdk import read_memory`로 같은 추가 읽기를 호출할 수 있습니다.

## 결과와 종료 코드

```text
outputs/case_001/
  analysis.db              # 조건 검색과 실행 상태
  progress.json            # 현재 진행 단계
  details/
    context.json           # 검증한 입력과 대상
    core_metadata.json     # Core 범위와 CPU 기록
    translation.json       # 커널 주소 변환 설정
    kernel_worker_result.json
    kernel/                # 커널 원문과 복구 자료
    kernel_forensics/      # 추가 프로세스 검사
    memory_reads/          # 명시적으로 추가한 바이트 읽기
    result.json
  logs/                    # 분석기 출력과 오류
```

선택 실행에서는 `kernel/<분석 종류>/` 아래에 원문이 생깁니다. 실제 위치는 `artifacts`에서 조회합니다. 주소와 큰 식별값은 DB에 문자열로 저장합니다. 파일 JSONL 목록은 각 행의 바이트 위치를 기록해 바로 찾아갑니다.

| 종료 코드 | 뜻 |
|---|---|
| `0` | 요청한 처리가 `complete` |
| `2` | 부분 완료·미연결·미지원·미요청·실행 중 또는 바이트 미확보 |
| `1` | 입력 오류, 해시 불일치, 실행 실패 |
| `130` | CLI 대기 중 Ctrl+C. SDK가 실패로 정리한 중단은 `1` |

`partial`은 일부 자료만 확보했다는 뜻입니다. 빈 목록은 정상·무해의 증명이 아닙니다. 상세 이유는 `summary`, `diagnostics`, 각 분석 원문에 있습니다. 강제 종료나 전원 중단 때에는 마지막 `running` 기록이 남을 수 있으며 자동 완료나 자동 재실행으로 바꾸지 않습니다.

## Python SDK와 개발

실제 실행 경로, PyO3 연결 여부, 같은 덤프의 시간·결과 비교는 [실행·성능 검증](docs/native_execution_validation.md)에 있습니다. 현재 제품은 Python의 해석 규칙과 PyO3로 연결한 Rust 읽기·근거 처리를 사용합니다. 최신 성능 비교는 [PyO3 구현·성능](docs/pyo3_acceleration.md)에 있습니다.

```python
from pathlib import Path
from memory_analyzer.sdk import AnalysisRequest, QueryFilter, analyze, get_run_status, query

result = analyze(AnalysisRequest(
    kernel_dump_dir=Path("inputs/kernel"),
    isf_path=Path("inputs/symbols/isf.json"),
    poddump_manifests=(Path("inputs/pod/manifest.json"),),
    poddump_core_dirs=(Path("inputs/pod"),),
    output_dir=Path("outputs/case_002"),
))
status = get_run_status(result.output_dir)
processes = query(QueryFilter(result.output_dir, "processes", limit=100))
```

```powershell
.venv\Scripts\python.exe -m pip install -e ".[dev]"
.venv\Scripts\python.exe -m pytest -q
.venv\Scripts\python.exe -m ruff check src/memory_analyzer tests
.venv\Scripts\python.exe -m build
```

SDK의 실행 함수는 완료까지 기다립니다. 다른 프로그램이나 창에서 `get_run_status()`를 호출하면 저장된 진행 상태를 확인할 수 있습니다. GUI·AI 연결은 SDK 밖에서 구현합니다.

설계와 연결 규약은 [SDK 설명](docs/sdk.md), 커널 원본의 파일별 해시는 [원본 목록](docs/kernel_source_manifest.json)에 있습니다. 런타임 참조 저장소의 분석 로직은 포함하지 않습니다. 도구는 입력 파일을 자동 삭제하지 않습니다.

## 터미널과 복구 내용 조회

```powershell
kkudrok show process 19588 terminal --out outputs/my_analysis
kkudrok show sockets --pid 19588 --contents --out outputs/my_analysis
kkudrok show files --path stealth --contents --out outputs/my_analysis
kkudrok show resource file:4177 --out outputs/my_analysis
```

PID와 파일 ID는 예시입니다. 먼저 자기 결과의 목록에서 고릅니다. 터미널은 확인된 세션의 입력과 출력을 한 패널에 보여 줍니다. 출력에서 같은 입력 줄을 찾으면 화면에서만 한 번 표시합니다. 찾지 못한 입력은 같은 패널의 `Additional input · order unknown`에 남깁니다. 입력을 넣을 정확한 시각은 추정하지 않습니다. 출력이 없으면 확보된 입력을 표시합니다. 저장된 색상·굵기·밑줄·반전은 색 출력이 켜져 있을 때 복원하며 `--color never`에서는 문자만 보여 줍니다. 원래 프롬프트는 유지하지만 새 프롬프트나 실행 시각을 만들지 않습니다. 남아 있는 버퍼이므로 전체 화면이나 완전한 실행 이력의 복원을 뜻하지 않습니다.

소켓의 `HOLDER (HOST PID / NAME / FD)`는 노드 기준 보유 프로세스와 그 프로세스의 FD 번호입니다. 원격 IP의 프로세스가 아닙니다. `SOURCE`가 다르면 같은 소켓의 별도 관측일 수 있습니다. 본문은 저장된 조각이 있을 때만 보여 줍니다. 파일의 `AVAILABLE`은 확보 가능 바이트이며 실제 저장한 본문과 다릅니다. `NOT SAVED`는 본문이 결과에 저장되지 않았다는 뜻입니다.

기본 `show`는 수집 시간 표를 생략합니다. 시각은 `show --json`의 inputs에 유지합니다. `POD`에는 저장된 이름을 우선 표시하고, 이름이 없으면 `uid:<Pod UID>`, 둘 다 없으면 `UNKNOWN`을 표시합니다. UID를 이름으로 복구한 것은 아닙니다.

런타임 연결의 우선 대상은 Go입니다. 설치된 연결 모듈은 커널과 별도 프로세스에서 함께 실행됩니다. 현재 Go 분석 코드는 병합하지 않았습니다. 연결 방법과 실패 처리는 [병렬 실행](docs/parallel_execution.md)을 참고하세요.
