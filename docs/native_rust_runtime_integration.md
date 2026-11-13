# 내장 Rust·C·C++ 런타임 분석기

kkudrok의 `runtime`은 Core마다 **Go, Rust, 그 밖의 ELF 프로그램(C·C++)** 중 무엇인지 먼저 식별하고, 그에 맞는 분석기를 실행합니다. 한 Pod에 서로 다른 언어의 프로세스가 함께 있어도 한 번의 `kkudrok analyze`로 모두 분석합니다. 명령과 필수 입력(KernelDump, ISF, PodDump manifest와 Core)은 그대로입니다.

| 런타임 | 패키지 | 원본 |
|---|---|---|
| Go | `go_runtime_analyzer` | Runtime-Analyzer-Integrate |
| Rust | `rust_runtime_analyzer` | Rust_Analyzer `50238d7` |
| C·C++ | `native_runtime_analyzer` | NativeAnalyzer `aabe87c` |

세 패키지는 같은 계층으로 나뉩니다: `memory_input`(입력) → `runtime_metadata`(함수·이름) → `runtime_state`(스레드·힙·객체) → `code_reconstruction`(코드) → `artifact_extraction`(조사 정보) → `runtime_analyzer`(실행과 보고서). 원본에서 가져온 파일과 바꾼 내용은 각 패키지의 `UPSTREAM.txt`에 있습니다.

## 런타임 식별

식별은 Core에 남은 바이트만 사용합니다. 실행 파일을 디스크에서 읽지 않습니다.

1. **Go**: 프로그램 이미지에서 읽을 수 있는 Go 빌드 정보가 있으면 Go입니다.
2. **Rust**: Go가 아니고, 프로그램 이미지에 rustc 소스 경로(`/rustc/<커밋>/`)가 있거나 Rust 런타임 메시지가 두 종류 이상 있으면 Rust입니다.
3. **Native**: 둘 다 아닌 ELF 프로그램입니다. Native는 "C 또는 C++로 확정"이라는 뜻이 아닙니다. 분석기가 C++ 근거(정의된 C++ 심볼, C++ 런타임 함수 수입, RTTI)를 찾으면 그 사실을 따로 기록합니다.

식별과 분석 지원은 다른 문제입니다. 예를 들어 Go 1.22 프로그램은 Go로 식별하지만 내부 구조 프로필이 없어 `unsupported`로 기록합니다. 이런 프로그램을 Native 분석기로 넘기지 않습니다. 식별 근거는 `show process PID identity`의 `identification.basis`에 저장됩니다.

분석 없이 식별만 할 수 있습니다. KernelDump는 필요하지 않습니다.

```powershell
kkudrok inspect --pod-manifest C:\cases\run\pod\manifest.json
```

## 공통 코드 복원

Rust와 C·C++는 `native_runtime_analyzer.code_reconstruction`을 함께 씁니다. 함수마다 다음을 만듭니다.

| 결과 | 내용 | 조회 |
|---|---|---|
| 역어셈블 | 명령, 바이트, Core 파일 위치, 호출 대상 이름 | `show code ID asm` |
| 제어 흐름 | 기본 블록, 분기, 호출 지점 | `show code ID control_flow` |
| 의사코드 | C 모양의 글. `if`/`else`, 반복문, 호출 인자, 문자열 값 | `show code ID pseudo` |
| 코드 바이트 | Core에서 읽은 바이트 그대로 | `show code ID bytes` |

**함수 범위**는 해제 정보(`.eh_frame`, 스택을 거슬러 올라갈 때 쓰는 표)에서 읽습니다. 이 표가 없는 프로그램(예: 정적으로 빌드한 musl busybox)은 진입점과 호출 대상을 따라가며 함수 시작을 추정하고, 추정이라는 사실을 결과에 남깁니다.

**함수 이름**은 메모리에 남은 것만 씁니다. 동적 심볼이 있으면 그 이름을, Rust 표준 라이브러리 함수는 내장 프로필의 코드 지문으로 이름을 붙입니다. 심볼이 없는 앱 함수는 `sub_<이미지 안 위치>`로 표시합니다. C++와 Rust 이름은 읽기 쉬운 형태로 풀어 씁니다(`_ZN4core3fmt5write17h…E` → `core::fmt::write`).

**의사코드**는 기계어를 그대로 옮긴 글이며 원본 소스가 아닙니다. 규칙은 다음과 같습니다.

- 블록은 항상 주소 순서로 씁니다. 앞으로 건너뛰는 조건 분기는 `if`, 뒤로 가는 분기는 반복문, 나머지는 `goto`로 씁니다. 구조는 실제로 있는 분기를 보기 좋게 쓴 것일 뿐이며 분기를 지어내지 않습니다.
- 레지스터 값은 식으로 들고 있다가 메모리 쓰기, 호출, 블록 끝에서 필요한 것만 문장으로 씁니다.
- 스택 변수는 함수 시작 시점의 스택 위치를 기준으로 `var_18`처럼 이름을 붙입니다.
- 규칙이 없는 명령은 `asm("...")`으로 원문을 남깁니다. 의미를 추측해서 바꾸지 않습니다.
- 호출 인자 개수는 그 블록에서 값이 들어간 인자 레지스터로 추정한 것입니다.
- 간접 호출과 점프 표의 대상은 해석하지 않습니다.

Rust 원본의 명령 단위 보기(`behavior.json`, `reconstructed.rs`, 최대 128개 함수)는 원본 명령줄 `python -m rust_runtime_analyzer.runtime_analyzer`에서 그대로 쓸 수 있습니다. kkudrok 실행에서는 공통 코드 복원이 프로그램 이미지의 모든 함수를 다루므로 이 보기를 따로 만들지 않습니다.

## Go와 비교한 지원 범위

| 항목 | Go | Rust | C·C++ |
|---|---|---|---|
| 함수 범위·이름 | 런타임 함수표 (원래 이름) | 해제 정보 + 동적 심볼 + std 코드 지문 | 해제 정보 + 동적 심볼 |
| 역어셈블·제어 흐름·코드 바이트 | 지원 | 지원 | 지원 |
| 의사코드 | Go 모양 | C 모양 | C 모양 |
| 실행 단위 | 고루틴 (`show goroutines`) | OS 스레드 (`frames`), tokio 작업 (`tasks`) | OS 스레드 (`frames`) |
| 호출 스택 | 고루틴 스택 | 해제 정보로 스레드 스택 | 해제 정보로 스레드 스택 |
| 힙 | Go 힙과 타입 | glibc 힙 블록 | glibc 힙 블록 |
| 객체 | 타입이 있는 객체와 필드 | String·Vec·HashMap·Box&lt;dyn&gt; 등 std 객체 후보 | C++ RTTI 객체 후보, 내용이 있는 힙 블록 |
| 타입 | 런타임 타입 정보 | std 타입 후보, dyn vtable | C++ RTTI 클래스 이름 |
| 조사 정보 | 파일·통신 등 | URL·HTTP·엔드포인트·환경변수·관련 프로세스 | URL·도메인·IP·환경변수·API 호출 지점·힙 문자열 |

Go와 같은 수준이 될 수 없는 항목과 이유는 다음과 같습니다.

- **고루틴이 없습니다.** Rust와 C·C++에서 `goroutines` 기능은 `UNSUPPORTED`로 기록합니다. 스레드는 `show process PID frames`에서 봅니다.
- **필드 이름과 지역변수 이름은 복원하지 않습니다.** C·C++와 Rust는 이 정보를 실행 중인 메모리에 두지 않습니다. 힙 블록 안의 값은 블록 안 위치(offset)로 표시합니다.
- **심볼이 없는 앱 함수의 원래 이름은 알 수 없습니다.** Go는 함수표에 이름이 남지만 Rust와 C·C++는 남지 않습니다.
- **Rust 객체와 tokio 작업은 후보입니다.** 메모리 모양으로 찾은 것이므로 `candidate`로 저장합니다.
- **힙 해석은 glibc 기준입니다.** musl이나 jemalloc 같은 다른 할당자를 쓰면 힙 블록을 나누지 못하고 그 사실을 문제로 남깁니다.
- **Rust std 객체 해석은 내장 프로필이 있는 버전만 합니다.** 1.88.0, 1.90.0, 1.91.0, 1.91.1, 1.92.0, 1.93.1, 1.94.0, 1.94.1, 1.95.0, 1.97.0, 1.97.1, 1.98.0, 1.99.0, 1.99.1입니다. 프로필이 없어도 스레드, 힙, dyn 객체, 코드 복원은 실행합니다.

## 결과 저장과 조회

대상별 `details/runtime/p<PID>_s<STARTTIME>/`에 Go와 같은 이름의 파일 5개를 저장합니다: `memory-input.json`, `metadata.json`, `runtime-state.json`, `code-reconstruction.json`, `artifacts.json`. 저장 직후 같은 실행 안의 결과를 SDK 배치로 넘기며, 저장한 JSON을 다시 읽어 분석하지 않습니다.

| 조회 | 내용 |
|---|---|
| `show process PID identity` | 식별한 런타임, 버전 또는 언어 근거, 식별 근거 |
| `show process PID frames` | 스레드별 호출 스택. 디코드한 함수는 `code_unit`으로 이어집니다 |
| `show process PID code`, `show code ID pseudo` | 함수 목록과 의사코드 |
| `show process PID objects`, `show objects ID` | 객체 후보와 힙 블록 내용 |
| `show process PID types` | C++ 클래스, Rust 타입 후보 |
| `show process PID tasks` | tokio 작업 (Rust) |
| `show process PID memory` | 힙 요약, 아티팩트 |
| `show find 이름` | 함수·객체 이름 검색 |

분석 완료 화면과 요약은 런타임별로 수치를 나눠 보여 줍니다.

## 예산과 누락 표시

기본값은 프로그램 이미지의 함수 6,000개, 코드 12MiB까지입니다. 라이브러리 함수는 스레드 스택에 있거나 객체가 가리킬 때만 디코드합니다. 예산에 닿으면 디코드하지 못한 함수 수를 문제로 남기고 기능 상태를 `LIMIT REACHED`로 기록합니다. 수집되지 않은 코드 바이트는 0으로 채우지 않고 빠진 범위로 기록합니다.

## 해석할 때 주의할 점

- 디코드한 호출과 분기는 "코드에 이 명령이 있다"는 사실입니다. 실제로 실행됐다는 증거가 아닙니다.
- 스택의 `stack_scan` 표시는 해제 정보가 없어 반환 주소처럼 보이는 값으로 추정한 프레임입니다.
- 문자열 값은 수집 당시 메모리에 남아 있던 바이트입니다. 환경변수는 프로세스 시작 때의 값이며, 실행 중 `setenv`로 바꾼 값은 힙에서 따로 찾아야 합니다.
- 분석용 CLI는 환경변수와 문자열을 가리지 않고 그대로 보여 줍니다.

## 검증

EC2 쿠버네티스에서 C, C++, Rust, Rust(tokio), Go 1.26.10 시험 프로그램을 Pod로 실행하고 PodDump와 KernelDump로 수집한 뒤, 수집한 노드(Linux, Python 3.12)에서 `kkudrok analyze`를 실행했습니다. 저장된 결과를 시험 프로그램 소스에서 가져온 사실과 대조했습니다.

| 수집본 | 프로세스 | 분석 시간 | 대조 |
|---|---|---|---|
| `native_lab_001` | C(-O0), C++, Rust, Rust(tokio) | 60.3초 | 34개 모두 통과 |
| `native_lab_stripped_001` | C(-O2), C++, Rust (모두 심볼 제거) | 60.3초 | 25개 모두 통과 |
| `mixed_lab_003` | Go 1.26.10, Rust, C++, C | 13분 47초 | 32개 모두 통과 |

대조 항목은 런타임 식별과 버전, 스택의 함수 이름, C++ 객체 타입, 힙과 객체에서 읽은 값, 의사코드에 나오는 호출과 문자열, 환경변수와 URL, 그리고 같은 프로세스의 수신 포트가 커널 분석 결과에 있는지입니다.

`mixed_lab_003`은 최종 코드 직전 빌드로 검증했습니다. 그 뒤의 변경은 Rust 의사코드의 문자열 표시입니다. Go가 들어간 실행의 시간과 메모리(최대 21.5GB)는 대부분 Go 분석 단계가 쓰며, 같은 실행의 Rust·C·C++ 네 프로세스는 합쳐 십여 초였습니다. 로컬에서는 단위·실수집본 테스트 21개가 통과했고, 생성한 의사코드 4,259개 함수의 구조(괄호, `break` 위치, `goto` 레이블)를 점검해 문제가 없었습니다. `pytest`·`ruff`·CI는 이번에 실행하지 않았습니다.
