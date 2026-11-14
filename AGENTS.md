# KKudroK Repository Rules

## 코드와 문서 동시 갱신 규칙

코드, CLI 옵션, 분석 로직, 저장소 스키마, 런타임/커널 추출 규칙을 수정할 때는 **같은 작업 안에서 `docs/CODEBASE_GUIDE.md`의 해당 설명도 반드시 함께 수정한다.** 코드만 바꾸고 문서를 방치하지 않는다.

## 설명 문서 작성 원칙

- `docs/CODEBASE_GUIDE.md`를 비롯한 설명 문서는 핵심 결론과 구체적인 내용부터 쓴다.
- 초등학생도 따라갈 수 있게 쉬운 한국어로 설명하고, 비유는 쓰지 않는다.
- 새 용어는 쉬운 말로 뜻을 먼저 풀어서 설명한다.
- 검토 날짜, 조사 과정, 작성자 설명, 작업 시각 같은 관리 기록을 독자용 본문에 넣지 않는다.
- 중요한 조건과 한계는 해당 내용을 설명하는 자리에서 한 번만 적고 반복하지 않는다.

## 구현 및 포렌식 원칙

- 시나리오 이름, 특정 Pod 이름/UID, IP, 포트, PID, 개인 경로를 소스 코드에 하드코딩하지 않는다. 보편적인 입력에서 동일하게 동작해야 한다.
- 지원 런타임은 **Go**, **Rust**, **Native(C·C++)**다. Python(CPython), Node.js, JVM, .NET 등 인터프리터·관리형 런타임은 `unsupported`로 분류하고 `native`로 오귀속하지 않는다.
- 분석 조회 CLI는 환경변수, 실행 인자, 소켓·파일·힙에서 복원한 바이트를 자동으로 마스킹하지 않고 원문을 제공한다. 터미널 제어 문자만 `presentation/terminal.py`의 `safe_text()`로 안전하게 표시한다.
- 서로 다른 노드에서 따로 수집한 덤프의 시각을 하나의 원자적 스냅샷처럼 합치지 않는다. 절대 시각(`CAPTURE_UTC`)과 노드별 부팅 후 나노초(`KERN_BOOT_NS`)를 구분한다.
- 증거 부재, 미수집(`POLICY_EXCLUDED` 등), 읽기 실패, 파싱 실패, 미지원을 구분하고 예외를 조용히 무시하지 않는다.
- 검증 명령 (`tests/`는 `.gitignore` 기준 로컬 전용): CI 검증(`.github/workflows/tests.yml`)은 `ruff check src/memory_analyzer`, `cargo fmt/clippy`, 인라인 스모크 테스트, `python -m build`를 실행하며, 로컬 전체 검증 시 `.venv\Scripts\ruff.exe check src/memory_analyzer tests/test_kkudrok_v4_integration.py`, `.venv\Scripts\pytest.exe tests -v`, `cargo fmt --manifest-path native/Cargo.toml --check`, `cargo clippy --manifest-path native/Cargo.toml -- -D warnings`를 함께 실행한다.
