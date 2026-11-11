# 파일 본문 저장

`show files` 목록에서 파일을 고르고 `--save-to`로 확보한 내용을 저장합니다. 별도 Python 스크립트는 필요하지 않습니다.

```powershell
kkudrok show files --path-contains process_files.py --out outputs/my_analysis
kkudrok show files 4989 --out outputs/my_analysis --save-to recovered/file_4989 --contents
```

`4989`는 예시입니다. 첫 명령에 나온 자기 결과의 `ID`를 넣습니다. `--save-to`에는 아직 없는 폴더를 지정합니다. `--contents`를 붙이면 저장 직후 각 조각의 앞 256바이트를 16진수와 문자로 보여 줍니다. 전체 확보 바이트는 파일에 저장됩니다.

## 조회와 저장

| 명령 | 읽는 자료와 하는 일 |
|---|---|
| `show files` | 분석 결과에 저장한 파일 목록 조회 |
| `show files ID --contents` | 해당 파일의 상세 정보와 분석 결과 안에 이미 저장된 본문 조회 |
| `show files ID --save-to 폴더` | 원래 KernelDump를 검증하고 확보한 바이트를 새 폴더에 저장 |
| `show files ID --save-to 폴더 --contents` | 저장과 본문 미리보기를 한 번에 실행 |

목록의 확보 가능 바이트와 실제 저장한 바이트는 다릅니다. `--contents`만으로 원본 덤프를 새로 읽지는 않습니다. `--save-to`로 저장한 파일은 별도 폴더에 남으며 분석 DB와 기존 결과를 바꾸지 않습니다. 이후 기존 결과를 조회하면 원래의 저장 상태가 그대로 보입니다.

## 저장 파일과 빠진 범위

```text
recovered/file_4989/
  save-report.json
  4989/
    saved-extent-0000000000007000-cff.bin
```

이 예는 원래 파일의 `0x7000` 위치부터 확보한 3,327바이트입니다. 앞부분을 0으로 채워 완전한 파일처럼 만들지 않습니다. 떨어져 있는 조각은 각각 저장합니다. `save-report.json`에는 원래 파일 위치, 바이트 수, 원본 덤프 위치, 해시, 빠진 범위와 저장 상태를 남깁니다. 중간에 실패하면 기록의 상태는 완료가 되지 않습니다.

기존 파일·폴더는 덮어쓰지 않습니다. 입력 폴더와 분석 결과 폴더 안에는 저장할 수 없습니다. 파일 저장에는 기존 복구 계획과 KernelDump가 필요하며 전체 분석을 다시 실행하지 않습니다.

## 원본 덤프를 옮긴 경우

```powershell
kkudrok show files 4989 --out outputs/my_analysis --save-to recovered/file_4989_moved --kernel-dump inputs/kernel --contents
```

기본값은 분석 당시 기록한 KernelDump 경로입니다. 위치를 옮겼다면 `--kernel-dump`로 새 위치를 지정합니다. 다른 수집본은 사용할 수 없습니다. 저장 전에 분석 당시의 덤프 해시와 복구 계획의 근거를 대조하고, 저장 뒤에도 LiME·범위 기록·manifest가 변하지 않았는지 확인합니다.

## SDK와 구현 위치

```python
from memory_analyzer.sdk import save_file

receipt = save_file(
    "outputs/my_analysis", "4989", "recovered/file_4989",
    include_contents=True,
)
```

| 파일·함수 | 역할 |
|---|---|
| `cli.py`의 `show` 처리 | ID·저장 폴더를 검사하고 명시적인 저장 요청을 SDK에 전달 |
| `sdk/query/reader.py`의 `ResultReader.query()` | 표시한 파일 ID로 DB의 한 행과 등록된 상세 자료 조회 |
| `sdk/recovery.py`의 `save_file()` | 상세 파일·입력 해시·저장 위치를 검사하고 기존 복구 함수를 호출 |
| `kernel_analyzer/recovery/file_selection.py`의 `save_selected()` | 확보 구간만 읽어 저장하고 출처·누락·해시 기록 |
| `presentation/recovery.py`의 `render_file_save()` | 저장 결과와 선택한 본문 미리보기 표시 |

목록의 ID는 전체 파일 목록을 기준으로 합니다. 기존 커널 선택 도구는 복구 가능한 파일만 세어 번호를 붙이므로 번호가 다를 수 있습니다. SDK는 목록에서 선택한 실제 기록과 복구 계획을 전달합니다. 번호만 기존 도구에 넘겨 다른 파일을 저장하지 않습니다. 저장 규격 1·2의 결과 모두 같은 방식으로 선택합니다.
