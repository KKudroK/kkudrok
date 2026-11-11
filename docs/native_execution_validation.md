# 실제 실행 경로와 성능 검증

**이 문서는 PyO3 연결 전 제품의 측정 결과입니다.** 당시 `analyze`를 추적했을 때 별도 Rust 실험 코드를 불러오는 연결과 설치 설정은 없었습니다. 이후 연결한 현재 구현과 전체 분석 비교는 [PyO3 구현·성능](pyo3_acceleration.md)에 있습니다. 아래 측정값은 당시 Python 구현에 해당합니다.

## 실제로 실행되는 코드

```text
memory_analyzer.cli.main
  → sdk.analyze / runner.pipeline.analyze
  → KernelAdapter.run
  → 현재 Python으로 kernel_worker 실행
  → kernel_analyzer.cli.main
  → all + forensics
  → Python 메모리 판독·주소 변환·분석
  → SDK 저장·입력 해시 재검사
```

CLI와 커널 작업 프로세스에서 실제 불러온 제품 모듈은 각각 51개와 75개였습니다. 제품용 Rust 확장은 없었습니다. 추적 실행에서 Python의 `X64Memory.translate()`는 5,397,059회, `X64Memory.read()`는 4,099,357회 호출됐습니다. 이 수치는 호출 경로의 근거이며 일반 실행의 시간 측정값은 아닙니다. 호출을 기록하는 작업 자체가 시간을 늘립니다.

`pyproject.toml`은 setuptools로 Python 패키지를 만듭니다. Cargo 설정, PyO3 바인딩, 제품용 `.pyd`·`.so`와 이를 불러오는 코드가 없습니다. 설치 파일도 `py3-none-any.whl`입니다. 빠른 처리용 파일이 있더라도 실제 작업 프로세스가 불러오지 않으면 `analyze`에는 적용되지 않습니다.

별도 실험 `experiments/perf_benchmark_rust_20261111/rust_engine`에는 Rust 실행 파일의 소스가 있습니다. 이 Cargo 설정에도 `pyo3` 의존성은 없습니다. 프로세스와 열린 파일 연결의 제한된 순회이며, FD 순회 상한과 실패를 건너뛰거나 기본값으로 바꾸는 경로가 있습니다. 제품의 파일 복구, 모든 근거 기록, 입력 검증, DB 저장까지 같은 범위로 수행하지 않습니다.

따라서 기존 `benchmark/`의 **0.651초와 약 150초, 약 19,000배, 전체 2~3초 예상**을 동등한 전체 분석의 성능 차이로 사용할 수 없습니다. Rust 사용이 무의미하다는 뜻은 아닙니다. 먼저 실제 연결을 만들고, 같은 값·누락·오류 처리까지 수행하는 조건에서 비교해야 합니다.

## 수정한 문제와 이유

| 파일 | 수정한 동작과 이유 |
|---|---|
| `src/kernel_analyzer/recovery/mapped_file_recovery.py` | 큰 JSON 보고서의 들여쓰기와 작은 쓰기 호출을 줄였습니다. 자료의 값·배열 순서·새 파일만 생성하는 규칙은 유지합니다. 보고서 전체를 문자열로 만드는 추가 메모리 비용이 있습니다. |
| `src/memory_analyzer/sdk/query/browse.py` | `find`의 전체 일치 개수는 SQL로 세고 요청한 범위만 가져옵니다. 여러 종류를 합친 페이지 순서를 유지하고 Unicode 대소문자 처리를 통일했습니다. 전체 개수를 세는 순회 비용은 남습니다. |
| `src/memory_analyzer/presentation/browse.py` | 실제 커널 결과에 저장된 IP·SP 위치를 읽도록 고쳤습니다. 모르는 격리 상태를 `UNKNOWN`으로 표시하고, Core의 짧은 이름·인자를 전체 실행 경로·명령줄로 표현하지 않습니다. |
| 같은 표시 파일 | 터미널 자료를 `Captured terminal buffer`로 표시합니다. 여러 대상이 공유하는 보고서는 그 범위를 밝힙니다. 제어 문자 표시, 전체 비밀값 마스킹, 잘못된 base64 오류 표시, 잘린 목록 개수 표시를 보강했습니다. |
| `tests/test_evidence_display.py` | 제어 문자·비밀값·알 수 없는 상태·실제 저장 필드·Unicode·종류를 넘는 페이지 나누기를 검사합니다. |
| `tests/test_report_serialization.py` | JSON 값과 순서 보존, 기존 파일 덮어쓰기 거부를 검사합니다. |

터미널 버퍼에 명령처럼 보이는 문자열이 있다는 사실만으로 실행 완료나 침해를 확정하지 않습니다. memfd라는 파일 종류나 파일 이름만으로 악성 여부를 판단하지 않습니다. 화면은 필요한 관측값을 먼저 보여 주되, 상세 근거는 저장된 결과에 남습니다. 일반 표의 비밀값 가리기는 저장 근거를 수정하는 기능이 아니며 모든 형태의 비밀을 찾아내는 검출기도 아닙니다.

## 같은 전체 분석의 시간 비교

Windows Python 3.14에서 같은 ghost 수집본, 같은 해석기, 여섯 커널 분석, 입력 해시 검사와 결과 저장을 포함했습니다. 실행 순서는 이전→개선, 개선→이전, 이전→개선입니다. 매번 새 결과 폴더를 사용했고 운영체제 파일 캐시는 비우지 않았습니다.

| 측정 | 이전 | 개선 |
|---|---:|---:|
| 1회 | 154.670초 | 143.321초 |
| 2회 | 147.411초 | 138.003초 |
| 3회 | 153.512초 | 142.596초 |
| 중앙값 | **153.512초** | **142.596초** |

전체 분석 중앙값은 **7.1% 줄었습니다.** 분석 경로의 변경은 JSON 보고서 쓰기입니다. 파일 내용의 값은 같지만 공백이 줄어 실제 파일 크기와 해시는 달라집니다. 각 결과는 자신의 실제 크기·해시로 검증했습니다. 성능 비교용 소스를 따로 고정했고, 이후 조회 화면과 페이지 나누기 수정은 별도 검사했습니다.

EC2 `r7i.xlarge`, Amazon Linux 2023, Python 3.11에서도 두 수집본을 각각 한 번씩 비교했습니다. 두 수집본의 커널 버전은 `6.18.56-125.164.amzn2023.x86_64`입니다.

| 수집본 | 이전 | 개선 | 파일 목록 |
|---|---:|---:|---:|
| `scenario_ghost_kernel_20261108` | 118.565초 | 106.307초 | 42,046개 |
| `scenario_kforensics_20261107` | 179.887초 | 161.612초 | 230,546개 |

EC2 값은 각 1회의 전후 결과입니다. Windows의 반복 측정 중앙값과 섞어 개선율을 계산하지 않습니다. 런타임 분석기는 미연결이며, 이번 작업에서 새로 병합하거나 PyO3 확장을 구현하지 않았습니다.

## 결과 보존과 검사 범위

Windows 3쌍, EC2 2쌍의 비교에서 차이는 없었습니다. 개수만 비교하지 않고 DB 값·순서, JSON·JSONL의 값, 누락 범위와 오류, 등록된 파일의 실제 크기·해시, 상세 기록 범위와 해시를 확인했습니다. 실행마다 달라지는 출력 경로·작업 ID·소스 해시·명시한 분석 시각과 진행 기록은 비교 코드의 허용 목록으로 정규화했습니다.

| 대조 범위 | DB 행 | 등록 파일 | 상세 기록 |
|---|---:|---:|---:|
| Windows ghost, 각 실행 | 127,637 | 1,698 | 42,102 |
| EC2 ghost, 각 실행 | 127,605 | 1,698 | 42,102 |
| EC2 kforensics, 각 실행 | 693,096 | 1,825 | 230,602 |

등록 파일 표는 실제 파일 검사로 별도 대조하므로 DB 행 수에서 제외했습니다. 같은 OS의 개선 전후를 비교한 수치이며 Windows와 Linux가 서로 완전히 같은 결과라는 주장은 아닙니다.

자동 검사 **144개가 Windows와 Linux에서 각각 통과**했습니다. 입력·해시 불일치, 읽지 못한 범위, 변조된 상세 기록, 잘못된 연결 규약, 원본 없는 조회, 이전 저장 형식, 표시·페이지 나누기를 포함합니다. 두 수집본의 전후 보존 검사는 같은 수집본의 정답 자료로 분석 정확도를 측정한 실험과 다릅니다. 다른 커널 버전 전체의 지원을 입증하지 않습니다.

이번 전체 실행의 종료 코드는 `2`입니다. 결과 생성 실패를 뜻하지 않으며, 저장된 일부 확보 상태와 런타임 미연결을 반영합니다. 입력 무결성은 모두 확인됐습니다. 빈 목록을 정상·무해의 증명으로 사용하지 않습니다.

## 조회 성능

EC2의 같은 kforensics 저장 결과에서 `/`를 검색했습니다. 전체 7,211개 중 첫 100개와 전체 개수가 전후에 같습니다. 각 11회 새 읽기 연결로 실행한 중앙값이며 Python 시작·CLI 출력 시간은 제외했습니다.

| 측정 | 이전 | 개선 |
|---|---:|---:|
| `find` 조회 중앙값 | 60.439ms | 42.392ms |
| Python 할당 최고량, 별도 측정 | 4,569,580바이트 | 49,789바이트 |

메모리 값은 `tracemalloc`으로 본 Python 할당량입니다. SQLite 내부 메모리나 프로세스 전체 사용량이 아닙니다. 조회 준비와 검색 조건은 같고 OS 파일 캐시는 비우지 않았습니다. 전문 검색 색인을 새로 만든 것은 아닙니다.

DB 형식 1→2의 생성·조회 비교는 [앞선 저장 검증](storage_validation.md)에 있습니다. 전체 DB 생성 중앙값은 2.963→3.108초로, 전체 생성 가속을 주장하지 않습니다. 상세 위치와 검증 정보 때문에 DB 크기는 늘었으며 조회가 빨라진 효과와 함께 봐야 합니다.

## 간단한 사용법

저장소 루트에서 실행합니다. `analyze`의 출력 폴더는 아직 없는 경로를 지정합니다.

```powershell
kkudrok analyze --kernel-dump dumps/scenario_ghost_kernel_20261108/kernel --isf dumps/scenario_ghost_kernel_20261108/symbols/isf.json --pod-manifest dumps/scenario_ghost_kernel_20261108/pod/manifest.json --out outputs/case_new
kkudrok show --out outputs/case_new
kkudrok show process 19902 execution --out outputs/case_new
kkudrok show process 19902 terminal --out outputs/case_new
kkudrok show find stealth --out outputs/case_new
kkudrok show code --engine runtime --out outputs/case_new
```

기본 조회는 관련 출처를 함께 보여 줍니다. 출처를 좁힐 때만 `--engine kernel`, `runtime`, `core`를 사용합니다. 런타임 코드 조회는 현재 `NOT CONNECTED`로 나옵니다. `--json`은 저장된 상세 자료 확인용입니다.

## 근거 자료와 발표 자료

실험 정본은 저장소 밖의 `experiments/native_execution_audit_20261111/`입니다. 아래 경로는 그 안의 상대 경로입니다.

| 자료 | 확인할 내용 |
|---|---|
| `outputs/native_execution_evidence.json`, `outputs/audit/` | 실제 Python 경로, 모듈, worker 명령과 호출 기록 |
| `outputs/paired_timing.json`, `outputs/*_execution.json` | 반복 측정 원값·명령·해석기·소스 해시 |
| `outputs/remote_validation.json`, `remote_candidate_validation.json` | EC2 환경과 두 수집본 실행 결과 |
| `outputs/comparison_*.json`, `scripts/compare_results.py` | 값·파일·상세 범위 대조와 정규화 허용 목록 |
| `outputs/query_before.json`, `query_after.json` | 조회 11회 원값과 Python 메모리 측정 |
| `outputs/tests_windows.xml`, `tests_linux.xml` | 두 OS의 검사 결과 |
| `outputs/release_verification.json` | 최종 설치 파일·이전 결과 조회·입력 해시 확인 |
| `outputs/show_*.txt` | 실제 CLI 출력 |

[Figma Architecture의 11~19장](https://www.figma.com/slides/5eRn7ucJbQezUVwTh744DR/Architecture?node-id=250-66)에 현재 구조·실행 경로·저장·실제 조회·성능·검증 한계·팀 논의 사항이 있습니다. 각 장의 발표자 노트에 세부 근거를 적었습니다. 1~10장의 기존 설계·영상은 유지했습니다.

## 후속 조회 규칙

위 검증 당시의 마스킹은 이후 사용자 정정으로 제거했습니다. 현재 분석용 CLI는 환경변수·인자·복구 바이트의 원문 값을 제공합니다. 제어 문자를 실제 터미널에 실행하지 않는 처리는 유지합니다. 현재 실행·후속 성능은 [PyO3 구현·성능](pyo3_acceleration.md), 화면·본문 조회는 [조회·저장 구조](query_storage_design.md)를 따릅니다.
