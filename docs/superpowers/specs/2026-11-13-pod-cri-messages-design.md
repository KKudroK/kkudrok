# Pod별 CRI 메시지 조회 설계

상태: 승인된 구현과 검증 완료. 독립 리뷰의 고아 링크 및 ContainerStats 대상 표시 수정까지 반영했다. 기준 커밋은 `5a837f6`이며 `feat/pod-cri-messages`에서 작업한다.

## 목적과 접근

`show pods`의 CRI 관측 수에서 개별 메시지로 이어지는 조회 기능을 제공한다.
분석가는 해당 Pod를 대상으로 한 메서드, 요청/응답 구분, 대상 컨테이너,
주요 메시지 필드와 원본 근거를 확인한다. 소켓을 소유한 Pod의 통신 전체를
보여주는 기능은 아니다. 현재 `cri_pod_links`의 대상 Pod 연결을 그대로 사용한다.

권장안은 기존 SQLite 인덱스로 관측을 선택하고 저장된 레코드/JSON에서 상세를
읽는 방식이다. 본문 전체를 별도 DB 컬럼에 복제하는 방식은 마이그레이션과
중복 저장을 요구하므로 채택하지 않는다. 조회 시 메모리를 재분석하는 방식도
이미 복원된 결과를 조회하려는 목적에 맞지 않는다. 이 권장안을 계획의 기본으로 둔다.

커널/Go 분석기, CRI 디코더, 중복 통합/Pod 매핑 로직과 DB 스키마는 변경하지 않는다.
새 수집, `show cri` 전역 검색, 단일 관측 ID 상세 명령, 메서드/유형 필터는 이번 범위에 넣지 않는다.

## 명령 계약

```bash
kkudrok show pod demo/cri-a cri --out outputs/my_analysis
kkudrok show pod --pod-uid <UID> cri --out outputs/my_analysis
kkudrok show pod demo/cri-a cri --out outputs/my_analysis --json
kkudrok show pod demo/cri-a cri --out outputs/my_analysis --limit 20 --offset 0
```

`selector`는 선택적 `namespace/name`, `section`은 필수 `cri`다. selector나
`--pod-uid` 중 하나는 필수다. 둘 다 제공하면 UID로 선택한 Pod의 저장된 이름이
selector와 일치해야 한다. UID가 이름 충돌을 해소할 수 있지만 확인할 수 없는
이름을 추정해서 일치시키지 않는다. bare Pod 이름이나 UID 위치 인수는 지원하지 않는다.

기존 `QueryFilter(category='pod', selector=..., section='cri', pod_uid=...)`를 재사용한다.
`limit` 기본 100, 허용 1~10000, `offset` 기본 0/음수 불가와 `--out`, `--json`,
색상 옵션은 기존 CLI 계약을 따른다. JSON 출력에서 터미널 머리말을 섞지 않는다.

## Pod 선택

- `show pods`와 동일한 전체 저장 Pod 목록을 사용한다. 기본 페이지 100개 밖의 Pod도 찾는다.
- 프로세스 및 매핑된 CRI 메타데이터를 합치는 기존 규칙을 공통 함수로 추출한다.
  기존 `show pods`의 값, 순서, 충돌 처리, 안내문은 유지한다.
- namespace/name은 정확히 일치하는 유일한 UID가 있을 때만 선택한다.
- 동일 namespace/name에 UID가 여러 개면 `ambiguous_pod`와 후보 UID를 반환한다.
- 이름이 없거나 충돌한 Pod는 UID로 선택한다. 이름 불일치 시 UID를 추측하지 않는다.
- 오류 코드는 `missing_pod_selector`, `invalid_pod_selector`, `unknown_pod`,
  `ambiguous_pod`, `conflicting_pod_selector`로 구분한다.

## 조회와 근거

`cri_observations`와 `cri_pod_links`를 연결해 선택한 UID의 `status='matched'`
링크만 조회한다. 관측의 전역 상태를 별도 필터로 더하지 않는다. 다른 엔티티의
충돌을 포함하는 목록 응답에서도 해당 Pod의 링크와 `show pods`의 집계가 기준이다.
인덱스가 사용 가능하면 `QueryResult.total == show pods의 해당 cri_count`가 성립해야 한다.
요청과 응답은 서로 다른 행이며, 원본 표현 개수만큼 행을 늘리지 않는다.

정렬은 method, Request/Response 순서, 전체 observation_id로 고정한다.
이는 표시 순서이고 실행 시각/순서가 아니다. SQL에서 count와 pagination을 처리한 뒤
선택된 페이지의 `record_id`만 `ResultReader.record()`로 읽는다. 메시지는
`ResultReader.detail(detail_file, json_pointer)`로 읽고 기존 해시 검증/캐시를 재사용한다.
필요한 연결 요청 레코드만 추가로 읽는다. 원본 덤프나 현재 클러스터에 접근하지 않는다.

인덱스가 없는 schema 1/구형 schema 2 또는 알 수 없는 인덱스 버전은 `NOT SAVED`다.
본문에 0 observations를 출력하지 않으며 `detail_payload.observation_count=null`로 둔다.
인덱스가 있고 해당 Pod의 링크가 없으면 `AVAILABLE`, 관측 수 0이다.
중복 통합 이전 인덱스는 저장된 관측 그대로 보여주고 기존 집계 의미라는 안내를 붙인다.
조회 중 재색인/스키마 변경을 하지 않는다. `representations`가 없는 구형 레코드는
기존 `detail_file`/`json_pointer`/`evidence_id`를 단일 근거로 사용한다.
레코드/상세 파일 누락, 변조, 잘못된 포인터는 기존 SDK 오류로 보고하며 0건으로 숨기지 않는다.

## 출력과 메시지 요약

터미널은 Pod namespace/name, 전체 UID, 관측 총수를 먼저 표시하고
`ID METHOD TYPE CONTAINER DETAILS` 열을 제공한다. `TYPE`은 Request/Response다.
표시 ID는 전체 관측 ID의 해시 앞 12자리부터 시작해 선택 Pod 전체 목록에서
충돌하지 않을 만큼 확장한다. 필터/페이지에 따라 다시 번호를 부여하지 않는다.
JSON은 전체 `observation_id`를 유지한다. 표의 길이 제한과 제어문자 이스케이프는
기존 `table()`/`safe_text()`를 재사용한다. `[PARTIAL]` 표시는 추가하지 않는다.

요약에는 `wire_present=true`인 이름/타입이 확인된 필드만 사용한다.
Protobuf 반복 필드를 dict로 덮어쓰지 않아 cmd 인자 순서와 반복 목록을 보존한다.

| 메시지 | DETAILS의 우선 필드 |
|---|---|
| ExecSync Request | cmd 배열, 관측된 timeout |
| ExecSync Response | 관측된 stdout/stderr 바이트 수, 관측된 exit_code |
| Exec/Attach Request | cmd(Exec), 관측된 stdin/stdout/stderr/tty |
| Exec/Attach Response | 관측된 URL |
| ContainerStatus Request | container_id |
| ContainerStatus Response | status.state, status.image.image |
| PodSandboxStatus Request | pod_sandbox_id |
| PodSandboxStatus Response | status.state, status.network.ip |
| CreateContainer Request | config.metadata.name, config.image.image, pod_sandbox_id |
| CreateContainer Response | container_id |
| RunPodSandbox Request/Response | config.metadata의 namespace/name / pod_sandbox_id |
| List 계열 Response | 관측된 반복 엔티티 수, message-wide 범위 표시 |
| 그 밖의 메서드 | decoded/unavailable 상태와 관측 필드 수 |

요약기는 저장된 디코더 출력을 읽을 뿐 Protobuf나 압축을 다시 해석하지 않는다.
빈 본문은 `no wire-present fields`로 표시한다. `schema_defaults`의 exit_code=0,
빈 stderr, ready 상태 등은 관측된 값처럼 요약하지 않는다. JSON에는 저장된
`schema_defaults`와 `wire_present` 표시를 그대로 보존한다. 바이트 값은 표에서
길이로 요약하고 JSON에서도 디코더가 저장한 길이/해시/hex 범위만 제공한다.

CONTAINER는 메시지의 단일 대상 컨테이너 ID와 명시적 이름을 우선한다.
이름은 해당 ID에 연결된 메시지 metadata 또는 같은 Pod/ID의 충돌 없는 저장
프로세스 근거에서만 얻는다. CreateContainer 요청은 config.metadata.name을
생성 요청의 이름으로 표시할 수 있으나 이미 실행 중인 컨테이너로 해석하지 않는다.
응답에 대상이 없으면 저장된 `request_observation_id`가 가리키는 같은 method의
Request이고 같은 Pod에 matched인 경우에만 요청의 대상을 표시한다.
연결 ID가 없으면 대상 미확정으로 두고, 연결 ID가 있지만 요청 레코드가 사라졌으면
기존 missing_record 오류로 보고한다. 다른 method/Pod를 가리키는 연결은 대상 표시에 사용하지 않는다.
JSON에 `container_basis`와 요청 관측 ID를 남겨 상속과 직접 관측을 구분한다.
이름이 없으면 ID 축약, 대상 불명/충돌/여러 대상/샌드박스 전용이면 `-`다.
List 메시지 전체의 컨테이너들을 선택 Pod 소속으로 일괄 표시하지 않는다.

JSON 행은 `observation_id`, `display_id`, `method`, `message_type`, `decode_status`,
`mapping_status`, `container_id`, `container_name`, `container_basis`, `details`,
`request_observation_id`(없으면 null), `representations`, `message`를 포함한다.
`message`는 저장된 메시지 구조 전체이며 여러 Pod를 포함한 목록 응답일 수 있다.
`detail_payload`에는 선택 Pod, CRI 인덱스 상태, 관측 총수와 근거 범위 안내를 둔다.
누락 필드/해석 불가 상태는 JSON의 null과 decode_status로 유지한다.

## 검증과 작업 제한

이름/UID 선택, 이름 충돌, 100개 넘는 Pod, 구형/빈 인덱스, 페이지 안정성,
다중 Pod 목록 응답, 응답 대상 상속, 기본값과 실제 관측의 구분, 반복 필드,
상세 해시 검증, 터미널 이스케이프와 JSON 보존을 테스트한다.
실제 `analysis_cri_fixed`에서 관측 6개와 요청/응답 3쌍을 확인한다.
ExecSyncResponse는 stdout=26 bytes이고 기본값인 exit_code=0을 관측으로 표시하면 안 된다.
조회 전후 DB/결과 파일 해시가 같아야 하며 덤프 접근 없이 조회할 수 있어야 한다.
전체 테스트, Ruff, 공백 검사와 Ponytail/독립 코드 리뷰로 마무리한다.

구현 시 `5a837f6`을 포함한 별도 기능 브랜치 `feat/pod-cri-messages`를 사용한다.
테스트와 덤프는 Git 제외 상태로 유지한다. 후속 요청으로 구현이 승인되었다. 커밋/push는 별도 요청 전까지 진행하지 않는다.
