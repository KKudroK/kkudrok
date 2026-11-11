# 대상별 조회와 결과 저장 구조

**대상을 고른 뒤, 필요한 항목과 그 근거를 보는 구조입니다.** 검색에 쓰는 작은 값은 SQLite에, 긴 상세 내용은 JSONL에, 확보한 원래 바이트는 바이너리 파일에 저장합니다. 런타임 분석 코드는 포함하지 않았으며 결과 전달 규약과 조회 경로만 준비했습니다.

새 분석은 저장 규격 2를 만듭니다. 기존 규격 1 결과는 변경하거나 다시 분석하지 않고 읽습니다. `show`는 원본 메모리를 열지 않습니다.

## 조회 순서

```powershell
kkudrok show --out run
kkudrok show process 19902 --out run
kkudrok show process 19902 fd 3 --out run
kkudrok show process 19902 memory --out run
kkudrok show process 19902 execution --out run
kkudrok show process 19902 terminal --out run
kkudrok show resource --out run
kkudrok show resource r1 --out run
kkudrok show code --out run
kkudrok show find stealth --out run
kkudrok show capabilities --out run
```

목록에서 확인한 ID로 상세 화면을 엽니다. 파일 검색 결과의 `file:123`도 `show resource file:123`으로 열 수 있습니다. ID는 예시이며 실제 결과의 값을 사용합니다. 파일 목록은 노드 범위입니다. 이름이 같다는 이유로 특정 프로세스의 파일로 취급하지 않습니다.

프로세스 화면은 `fd`, `fds`, `threads`, `sockets`, `memory`, `calls`, `ipc`, `network`, `identity`, `execution`, `isolation`, `memfd`, `terminal`, `code`, `objects`, `goroutines`를 지원합니다. 아직 연결되지 않은 런타임 결과는 `NOT CONNECTED`입니다. 같은 PID의 실행이 여러 개면 임의로 선택하지 않고 `target_id`나 `process_key`를 요구합니다.

화면은 긴 내용을 줄여 보여 줍니다. `--json`을 붙이면 저장된 전체 값을 받습니다. 기존 `show processes`, `fds`, `files`, `threads`, `address`, `raw_pointer` 등도 유지합니다. `fds --detail/--contents`, `sockets --detail/--contents`, `threads --detail`, `memory_reads --input-id`도 지원합니다.

## 출처를 함께 보고 필요할 때 좁히기

`--engine kernel`, `--engine runtime`, `--engine core`는 새 대상별 조회에서만 쓰는 선택 필터입니다. 기본은 모든 출처입니다. Core는 별도 분석기가 아니라 수집된 프로세스 메모리의 구간·CPU 기록 출처입니다.

```powershell
kkudrok show process 19902 memory --engine core --out run
kkudrok show process 19902 threads --engine kernel --out run
kkudrok show code --engine runtime --out run
```

같은 대상의 정보는 같은 항목 아래 출처별 관측으로 반환합니다. 런타임은 `target_observations`에 대상·항목·상세 기록을 제출할 수 있습니다. 같은 함수 이름, 주소, FD 번호만으로 다른 입력의 관측을 합치지 않습니다. Core와 커널의 같은 TID도 별도 행입니다. 고루틴과 OS 스레드는 다른 목록입니다.

자원 상세는 보유자와 프로세스별 관측을 보여 줍니다. 공통 기록에 프로세스별 관측을 적용하는 기존 `resolve_file` 규칙을 유지합니다. 터미널 자료는 여러 프로세스가 포함된 수집본 전체 보고서이며 `shared_capture_terminal_report` 범위를 명시합니다.

지원 상태는 저장된 `capabilities`에서 읽습니다. 미연결·미지원·미수집·미실행·읽기 실패·해석 실패·처리 한도·검색 결과 없음을 구분할 수 있습니다. 연결 규약이 지원하는 상태와 실제 분석기가 보고한 상태는 다릅니다. 기존 커널 원문의 누락과 오류는 그대로 남깁니다. `AVAILABLE`은 저장 자료를 읽을 수 있다는 뜻이며 완전 수집이나 정상·무해 판정이 아닙니다. 기존 JSON 상태와 종료 코드는 호환을 위해 유지합니다.

## 실제 저장 구조

```text
result/
  analysis.db                 검색값, 관측 연결, 기록 위치와 해시
  manifest.json               새 묶음의 크기·해시·기록 수
  records/details.jsonl       프로세스 항목과 분석기가 제출한 상세 기록
  blobs/captured.bin          실제 바이트 조각이 있을 때 생성
  details/                   기존 원문, 입력·대상·실행 설명, 커널 결과
  logs/                      실행 실패와 작업 로그
  cache/                     주소 변환 준비 자료
  progress.json              진행 상태
```

기존 원문은 삭제하지 않습니다. 알지 못하는 필드와 기존 JSON Pointer를 보존하기 위해서입니다. 큰 파일 목록 JSONL은 복사하지 않고 원래 행의 위치·길이·해시를 DB에 기록합니다. 프로세스별 상세 투영은 빠른 조회를 위해 별도로 저장하며 원래 파일과 위치를 함께 남깁니다.

| 표 | 담는 정보와 이유 |
|---|---|
| 기존 실행·입력·분석기·오류·원문 표 | 실행·수집 시간·입력 해시·오류·원문 위치 유지 |
| 기존 프로세스·FD·소켓·스레드·파일·로그·고루틴·추가 읽기 표 | 기존 조회값·ID·순서·참조 유지 |
| `record_refs`, `file_records` | 상세 한 건의 위치·길이·해시, 파일 목록과 기록 ID 연결 |
| `process_sections`, `target_observations` | 기존 커널/Core 항목과 새 분석기의 대상별 관측 |
| `capabilities` | 분석기·기능·대상별 지원 상태 |
| `resources`, `resource_owners`, `socket_owners` | 자원과 보유자 연결, 소켓 PID 검색 |
| `code_units`, `code_ranges`, `code_representations` | 함수/영역, 비연속 범위, 코드 형태·생성 도구·버전 |
| `runtime_objects`, `evidence_links` | 객체 검색값과 명시적으로 제출한 관계·근거 |
| `blob_refs` | 실제 바이트 위치와 원본 입력·주소·오프셋 |
| `storage_state` | 목록 생성 완료 여부. 반복 마감 시 중복 생성 방지 |

새 주소 열은 정확한 8바이트 값을 큰 자리부터 저장합니다. 부호 있는 정수 범위를 넘는 커널 주소도 잃지 않습니다. 코드 범위 끝은 **포함값**입니다. SDK 입력은 정수이며 조회한 주소 범위와 바이트 주소는 JSON에서 16진수 문자열입니다. 기존 주소 열과 전용 상세 JSON의 원래 표현은 호환을 위해 유지합니다.

## 코드와 원래 바이트

코드는 `region_inspection`, `machine_code`, `bytecode`, `disassembly`, `pseudocode`, `captured_source`, `control_flow`로 구분합니다. 커널의 실행 영역 검사는 `region_inspection`이며 의사 코드로 표시하지 않습니다.

```powershell
kkudrok show code <unit_id> --out run
kkudrok show code <unit_id> asm --out run
kkudrok show code <unit_id> pseudo --out run
kkudrok show code <unit_id> source --out run
kkudrok show code <unit_id> bytes --out run
kkudrok show code <unit_id> evidence --out run
```

생성한 의사 코드에는 `GENERATED PSEUDOCODE`를 표시합니다. 상세 기록은 원래 `text`, `line_map`, `source_map`, `gaps`, `unprocessed`, 미해결 정보와 추가 필드를 보존합니다. 줄 하나의 근거는 여러 조각일 수 있습니다. 소스 본문을 실제 확보했을 때만 `captured_source`를 제출합니다.

`bytes`는 `blob_ids`가 가리키는 저장 조각을 읽습니다. 빠진 구간을 0으로 채우거나 원본에서 새로 읽지 않습니다. `evidence`는 생성 텍스트를 제외한 근거·누락 정보와 기록 위치를 보여 줍니다. 코드 형태를 저장하지 않았다면 `NOT SAVED`입니다. 현재 제품에는 런타임 함수 복원 결과가 없으므로 이 경로는 연결용 시험 자료로 검증했습니다.

## 불필요한 쓰기와 읽기를 줄인 부분

- 작은 JSON은 64KiB 이하로 나눠 읽습니다. 크기 제한·중복 키·잘못된 숫자 검사는 유지합니다.
- 같은 열을 가진 연속 행은 묶어서 삽입합니다. 열 검사는 연결 동안 재사용하고 행 순서·자동 ID·기본값·NULL을 보존합니다.
- 파일 ID 숫자 정렬과 FD 소유자·소켓 PID·코드/객체 대상을 위한 색인을 둡니다. 부분 문자열 검색은 기존 `instr` 의미를 유지합니다.
- 상세 조회는 해당 기록만 읽고 SHA-256을 대조합니다. 한 요청 안에서 같은 파일을 다시 열지 않습니다. 구형 자료는 기존 파일 전체 검증을 유지합니다.
- 새 분석기 결과는 항목 수·바이트 수를 제한한 `ResultBatch`로 받습니다. SQLite 쓰기는 한 담당자가 처리하며 `WAL + synchronous=FULL`을 유지합니다.
- 상세 파일을 flush·fsync한 뒤 DB를 커밋합니다. 처리 도중 예외가 나면 DB와 이번에 붙인 묶음 바이트를 되돌립니다. 갑작스러운 프로세스 종료로 남을 수 있는 미참조 꼬리 바이트는 조회하지 않습니다. 중단 작업의 자동 재개는 제공하지 않습니다.
- 완료 묶음에 새 분석 배치를 추가하는 것은 거부합니다. 재분석은 새 결과 폴더를 사용합니다. 명시적 `read-memory` 저장은 별도로 유지합니다.

커서식 페이지 이동, FTS/trigram 검색, 압축·묶음 분할, 프레임·타입·힙 할당 전용 검색표는 아직 적용하지 않았습니다. 현재의 정확한 총개수·부분 문자열 의미를 유지하고 실제 런타임 출력과 검색 조건이 확인된 뒤 전용 표를 추가하기 위한 선택입니다. 존재하지 않는 분석 값을 빈 공통 열로 늘리지 않습니다.

파일별 역할은 [구현 명세](implementation_specification.md), 연결 예는 [런타임 전달 규약](runtime_contract.md), 측정 조건과 수치는 [저장·조회 검증](storage_validation.md)에 있습니다.

## 터미널·소켓·파일을 읽는 방식

프로세스의 첫 화면에는 저장된 상세 항목뿐 아니라 실제 조회 가능한 FD·스레드·소켓과 출처별 개수를 표시합니다. `--engine runtime`에 커널 코드 수를 섞지 않으며, 아직 분석기를 연결하지 않은 항목을 0개 분석 완료로 표시하지 않습니다.

터미널은 서로의 연결을 확인한 PTY만 한 세션으로 묶습니다. 모든 확인된 보유 PID·FD를 표시합니다. 유효 보관 범위가 있으면 할당된 전체 공간 대신 그 범위를 표시합니다. 이전 결과에 범위 정보가 없으면 `Allocation; valid length unknown`을 명시합니다. 확인된 세션의 입력과 출력을 한 패널로 표시합니다. 유효 출력의 완전한 줄이나 원래 프롬프트 뒤에서 같은 입력 줄을 순서대로 찾으면 화면에서만 중복을 접습니다. 같은 명령이 여러 번 나오면 서로 다른 출력 위치와 대조합니다. 공백·손상된 UTF-8·미수집 구간을 넘겨 같은 줄로 취급하지 않습니다. 일치하지 않는 입력은 같은 패널의 `Additional input · order unknown`에 남기며 정확한 실행 순서는 추정하지 않습니다. 문자열 일치는 입력 반향이나 실행의 확정 근거가 아닙니다. 원래 입력·출력 바이트와 JSON은 변경하지 않습니다. 프롬프트·비밀값을 포함한 원문 텍스트를 유지하고 화면을 지우는 제어 문자는 실행하지 않습니다. 저장된 SGR 색상·굵기·밑줄·반전은 허용한 값으로 다시 만들어 표시합니다. 기본/밝은 색·256색·RGB를 지원합니다. 제목·상태 질의 제어는 표시에서 제거하고 나머지는 이스케이프해 보입니다. 색 지정이 없으면 도구의 기본 색을 사용하며 원래 터미널 테마의 정확한 색조까지 복원하는 것은 아닙니다. 원시 바이트는 JSON에 그대로 남습니다. 화면 폭에 맞춰 줄을 접으며 각 버퍼의 80개 표시 줄을 넘으면 생략 개수를 표시합니다.

소켓은 관계 조사와 네트워크 조사에서 본 원문 관측을 각각 유지합니다. `SOURCE`, 노드 기준 PID, 프로세스명, 해당 FD로 누구의 관측인지 확인합니다. 같은 PID의 실행이 여러 개면 임의로 이름을 연결하지 않습니다. 숫자 TCP 상태는 화면에서 이름으로 바꾸며 JSON의 원래 값은 유지합니다. UNIX 상태 숫자를 TCP 상태 이름으로 바꾸지 않습니다.

`show sockets --contents`와 `show files --contents`는 이미 저장된 조각만 읽습니다. 각 조각은 등록 파일의 크기·SHA-256과 상세 참조를 확인합니다. 최대 16조각, 조각당 앞 256바이트를 미리 보여 줍니다. 전체 파일 위치와 잘린 범위도 표시합니다. 파일의 복구 계획은 본문 파일이 아니므로 `exports`가 없는 결과는 `NOT SAVED`입니다. 새로운 본문 복구를 show에서 몰래 실행하지 않습니다.

DB 형식과 삽입 규칙은 그대로 유지했습니다. 이 화면을 위해 DB에 소켓 소유자·본문·터미널 문자열의 사본을 추가하지 않습니다. 기존 검색 행과 검증된 상세 기록에서 필요한 정보를 읽습니다. 가리기 규칙은 이름만 보고 분석 근거를 바꿀 수 있어 분석 조회에 적용하지 않습니다. 공유용 내보내기의 선택 마스킹은 별도 후속 기능입니다.

기본 요약은 수집 시간 표를 표시하지 않으며 JSON의 원래 시각은 유지합니다. Pod 이름이 저장되지 않았다면 `POD` 열에 확인된 UID를 표시합니다. 이름도 UID도 없으면 UNKNOWN입니다. 현재 pod_name은 PodDump manifest의 pod_name에서 가져옵니다. 이름 누락을 Pod 부재로 해석하거나 다른 수집본·현재 Kubernetes 상태에서 추정해 채우지 않습니다.
