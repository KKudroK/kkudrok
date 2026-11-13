# 런타임 결과 전달 규약

**런타임 분석기는 메모리를 해석하고, 공통 저장부는 받은 결과를 검증해 저장합니다.** 기본 `RuntimeAdapter`는 worker에서 대상마다 런타임을 식별하고 Go, Rust, C·C++ 분석기 중 하나를 실행합니다. 원본 분석과 조회 대응은 [Go 런타임 통합](go_runtime_integration.md)과 [Rust·C·C++ 런타임 통합](native_rust_runtime_integration.md)에 있습니다.

`AnalyzerRegistry`에 등록하는 실행 대상은 `name`과 `run(context, memory, request)`를 제공합니다. `run`이 반환하는 `EngineResult`의 기존 `summary_records`·`detail_files`는 그대로 쓸 수 있습니다. 새 코드·객체·대상별 관측은 `batches`로 전달합니다. Python과 Rust 중 어느 쪽이 분석해도 같은 전달 형식을 사용합니다. 저장부가 분석 방식이나 메모리 판독기를 바꾸지는 않습니다.

내장 Go 분석기의 병렬 실행·후속 결과 연결은 [병렬 실행 규약](parallel_execution.md)을 따릅니다. 기본 `run`은 다른 분석기의 완료를 기다리지 않습니다. 커널 자원과 연결할 근거가 있는 관계는 양쪽 저장 후 `link_results(context, reader, request)`에서 제출합니다.

## 전달 항목

| 이름 | 필수 내용 | 역할 |
|---|---|---|
| `EvidenceRecord` | `record_id`, `kind`, `payload` | 원래 상세 값을 보존. 대상·입력·원래 파일·원문 위치·규격 버전을 추가할 수 있음 |
| `CapturedBlob` | `blob_id`, `input_id`, `address_space`, `address`, `source_file_offset`, `data` | 실제 확보한 bytes와 원본 위치. 0으로 채운 누락을 제출하지 않음 |
| `ResultBatch` | `records`, `blobs`, `tables` | 제한된 크기로 전달하는 한 묶음 |
| `Capability` | `feature`, `status`, 선택 `target_id` | 기능별 전체 또는 대상별 수행 상태 |

대상 ID는 `context.processes`의 키, 입력 ID는 그 대상의 `core_input_id` 또는 등록된 LiME 입력 ID입니다. 프로세스 이름이나 PID만으로 새 대상 ID를 만들지 않습니다. 기록·함수·객체 ID는 결과 묶음 안에서 유일하게 만들며 분석기 이름을 앞에 붙이는 방법을 권장합니다.

한 배치는 최대 10,000항목·128MiB이며 기록 하나 또는 바이트 조각 하나는 최대 64MiB입니다. 큰 함수나 객체는 근거가 연결된 여러 기록으로 나눕니다. 이 제한은 저장된 크기 기준이며, 분석기 내부의 메모리 사용량을 제한하는 장치는 아닙니다. 배치를 차례로 반환하는 반복 전달도 지원합니다.

## 검색용 표

`tables`는 다음 표만 받습니다. 열 이름·SQL 제약·대상·분석기 소유권을 검사하며 알 수 없는 표나 열은 거부합니다. 삽입 순서는 저장부가 참조 순서에 맞춥니다.

| 표 | 주요 열 |
|---|---|
| `code_units` | `unit_id`, `target_id`, `input_id`, `module_id`, `name`, `kind`, `record_id` |
| `code_ranges` | `unit_id`, `ordinal`, `address_space`, `start_addr`, `end_addr` |
| `code_representations` | `representation_id`, `unit_id`, `kind`, `producer`, `producer_version`, `status`, `record_id` |
| `goroutines` | `target_id`, `goid`, 실행 상태, `detail_file`, `json_pointer` |
| `runtime_objects` | `object_id`, `target_id`, `input_id`, `address`, `type_name`, `object_kind`, `status`, `record_id` |
| `target_observations` | `target_id`, `section`, `record_id`, `status` |
| `evidence_links` | `link_id`, `source_id`, `target_id`, `relationship`, `status`, `record_id` |

`engine`은 저장부가 실제 제출한 분석기 이름으로 넣습니다. 함수·객체의 기록은 같은 분석기·대상·입력에 속해야 합니다. 코드 범위와 표현도 같은 분석기의 함수를 가리켜야 합니다. 같은 주소여도 입력과 대상이 다르면 별개입니다. 주소는 부호 없는 64비트 정수로 전달하며 범위 끝은 포함값입니다.

`target_observations.section`은 `memory`, `calls`, `execution`, `identity` 같은 프로세스 화면 항목입니다. 상세 내용은 분석기 고유 형식을 유지하므로 커널의 필드 모양을 억지로 따를 필요가 없습니다. `evidence_links`는 이미 저장된 코드·객체·자원 ID만 연결하며 `candidate`, `confirmed`, `rejected`를 구분합니다. 관계를 제출했다는 사실만으로 실제 실행·공격·동일 객체를 확정하지 않습니다.

지원 상태는 `available`, `unconnected`, `unsupported`, `not_captured`, `not_run`, `read_error`, `parse_error`, `limit_reached`, `no_match`, `failed` 중 하나입니다. Go 버전별로 지원이 다르면 대상별 `Capability`로 제출합니다. 하나의 버전에서 가능한 힙 해석을 다른 버전에도 가능하다고 표시하지 않습니다.

## 생성 코드 예

아래는 **연결 형식을 설명하는 값**입니다. 실제 분석 결과를 생성하는 구현은 아닙니다.

```python
from memory_analyzer.sdk import EvidenceRecord, ResultBatch

detail = EvidenceRecord(
    record_id="runtime:fn17:pseudo:v1",
    kind="generated_code",
    target_id=target.target_id,
    input_id=target.core_input_id,
    payload={
        "text": generated_text,
        "original_source": False,
        "generated_names": True,
        "line_map": line_to_evidence,
        "source_map": source_locations,
        "blob_ids": saved_blob_ids,
        "gaps": uncaptured_ranges,
        "unprocessed": budget_limited_ranges,
        "unresolved": unresolved_expressions,
        "producer_options": analysis_options,
    },
)
batch = ResultBatch(records=(detail,), blobs=tuple(captured_blobs), tables={
    "code_units": [{"unit_id": "runtime:fn17", "target_id": target.target_id,
                    "input_id": target.core_input_id, "module_id": module_id,
                    "name": function_name, "kind": "function", "record_id": detail.record_id}],
    "code_ranges": [{"unit_id": "runtime:fn17", "ordinal": 0,
                     "address_space": "process_virtual", "start_addr": start,
                     "end_addr": end_inclusive}],
    "code_representations": [{"representation_id": "runtime:fn17:pseudo:v1",
                              "unit_id": "runtime:fn17", "kind": "pseudocode",
                              "producer": analyzer_name, "producer_version": analyzer_version,
                              "status": interpretation_status, "record_id": detail.record_id}],
})
```

`line_map`·`source_map` 등 상세 필드의 내용은 원래 값을 그대로 저장합니다. 저장부는 근거의 입력·소유권·길이·해시를 검사하지만 디컴파일의 의미적 정확성이나 줄별 추론을 증명하지 않습니다. 줄 근거는 여러 주소 조각 또는 연결 없음으로 표현할 수 있습니다. 알려지지 않은 추가 필드도 버리지 않습니다.

`blob_ids`는 같은 분석기·입력의 저장 바이트만 가리킬 수 있습니다. `CapturedBlob`의 파일 오프셋과 길이는 등록된 입력 크기 안이어야 합니다. 실제 바이트는 `MemoryRouter`가 확인한 읽기 결과에서 가져오는 것이 분석기의 책임입니다. 저장부는 원본을 다시 읽어 바이트를 재해석하지 않습니다.

완료된 결과에 배치를 뒤늦게 넣는 호출은 거부합니다. 새 분석이나 코드 변환 버전은 새 결과 폴더를 사용합니다. 파일 flush·fsync와 DB 커밋이 끝나기 전의 배치는 완료 결과로 표시하지 않습니다. 조회 화면은 분석기 설치 없이 저장 결과만 읽습니다.

실제 시험 예는 `tests/test_browse_storage.py`의 런타임 선행 실행, 생성 코드·누락·추가 필드·바이트 왕복, 잘못된 참조와 저장 롤백 검사에 있습니다. 이 시험 성공을 실제 Go/CPython 분석기 병합으로 해석하지 않습니다.

고루틴 배치는 runtime만 제출할 수 있으며 대상 ID와 먼저 등록한 `details/runtime/` 상세 파일을 검증합니다. 내부 Go 모델에서 원본 JSON 저장 후 생성하는 배치는 원본 JSON을 재입력하지 않습니다.
