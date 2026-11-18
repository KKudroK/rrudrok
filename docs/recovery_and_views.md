# 파일 복구와 결과 읽기

CLI 화면의 제목·상태·설명·오류·도움말은 영어로 표시합니다. 분석 진행 화면은 바뀐 줄만 0.5초 간격으로 갱신합니다. 분석 자체를 일부러 늦추지는 않습니다.

`rrudrok show`에서 **Processes with Core**는 프로세스 메모리를 직접 수집한 분석 대상입니다. **Processes from kernel only**는 커널 메모리에서 발견했지만 Core 입력이 없는 프로세스입니다. 두 수를 합하면 전체 프로세스 수가 됩니다. `show processes`도 두 종류를 나누며 Core 대상을 먼저 표시합니다.

## 복구한 원문과 연결 후보

청록색은 메모리에서 읽은 원문입니다. 악성·정상 판정을 뜻하는 색은 아닙니다. 세션 하나마다 구분선을 넣고 원문 내용을 따로 표시합니다. 메모리에는 이전 값의 조각이나 다른 값으로 덮인 내용이 남을 수 있으므로 이상한 문장을 정상 문장으로 고쳐 쓰지 않습니다.

**MATCHING TEXT**는 여러 기록을 연결할 때 참고할 문자열 후보입니다. 요청·추적 ID 필드와 일정한 모양의 식별 문자열에서 찾습니다. 같은 토큰이 두 파드에 있다는 사실만으로 전송 방향이나 공격을 확정하지 않습니다. JSON의 기존 `correlation_ids` 이름은 호환성을 위해 유지합니다. 시험 시나리오의 특정 토큰 이름을 찾아내는 규칙은 사용하지 않습니다.

## drift의 의미

`show drift`는 파일과 실행 가능 메모리에서 발견한 흔적을 모아 봅니다.

| 종류 | 뜻 |
| --- | --- |
| `memfd_fileless` | 메모리에 만든 실행 파일의 흔적 |
| `unlinked_artifact` | 디렉터리에서 연결이 끊겼지만 메모리에 남아 있는 파일 |
| `writable_container_artifact` | 컨테이너가 쓰기 가능한 곳에서 발견한 파일 |
| `modified_exec_vma` | 실행 가능 메모리 관련 관측. `anon_exec`는 연결된 파일이 없는 메모리 영역 |

`anon_exec`만으로 변조나 악성을 확정하지 않습니다. 시작 전 파일 목록이나 같은 파일의 원래 내용과 비교하지 않았다면 변경 시각도 알 수 없습니다. `no recovered content recorded`는 저장된 복구 내용이 없다는 뜻입니다. 파일 ID가 없으면 해당 행을 파일 저장 명령에 바로 사용할 수 없습니다.

메모리(실행 중인 함수 인자, Go `.bss`/`.data` 전역 변수 루트, 소형 힙 객체, Rust/C/C++ 전역·힙 버퍼)에서 대칭 키와 논스(nonce)를 찾았고, 커널 페이지 캐시에 남은 암호화 파일(예: `.enc`)의 128비트 인증 태그 검증(`AES-128/192/256-GCM` 또는 `ChaCha20-Poly1305`)을 통과하면 `show drift`에 `AEAD DECRYPT ... tag=VERIFIED (128-bit)`와 복호화한 원문(`DECRYPTED FILE DATA`)을 함께 표시합니다. 태그 검증에 실패한 후보는 출력하지 않습니다.

## 파일 내용 저장

커널에 남은 파일 내용의 일부를 저장할 수 있습니다. 먼저 `show files`에서 파일 ID를 확인합니다.

```text
rrudrok show files --all
rrudrok show files --file-id <ID> --save-to <새폴더>
rrudrok show files --file-id <ID> --save-to <새폴더> --max-bytes 4096
```

누락된 바이트를 0으로 만들지 않습니다. 전체 내용이 있을 때만 원래 이름으로 저장하며, 일부 내용은 파일 안의 위치를 이름에 붙여 따로 저장합니다. `report.json`에 확보한 바이트 수, 빠진 구간, 읽기 실패, 출력 한도 때문에 저장하지 못한 구간을 남깁니다. 출력 한도 안에 들어가는 구간은 유지하고, 뒤쪽의 짧은 구간도 한도에 들어가면 저장합니다. 기존 출력 파일은 덮어쓰지 않습니다.

메모리에서 큰 페이지의 크기를 읽을 때 해당 ISF의 `page` 또는 `folio` 정보를 사용합니다. `_nr_pages`, `_folio_nr_pages`, 구형 `page`의 첫 뒤쪽 항목에 있는 `compound_order`를 구분합니다. 페이지의 소유 mapping·파일 위치·참조 수·정렬을 함께 확인합니다. 지원되지 않거나 수집되지 않은 정보를 작은 페이지로 임의 해석하지 않고 파일 상세 근거의 `issues`에 남깁니다.

이 규칙은 [KKudroK의 파일 복구 호환성 변경](https://github.com/KKudroK/kkudrok/commit/b2a3f69e0c8b83ca8bf0e0e4c09cb0b8d9bdb992)을 Rust의 페이지 캐시·경로 해석·구간 저장 방식에 맞게 반영한 것입니다. x86-64, 4KiB 기본 페이지, 4단계 페이지 테이블, 64바이트 `struct page` 범위입니다. Python 도구의 별도 프로세스 매핑 내보내기 전체를 옮긴 것은 아니며, rrudrok의 파일 저장은 페이지 캐시 근거를 사용합니다. 임의의 모든 커널 빌드를 지원한다는 뜻은 아닙니다.

## 종료된 파드와 타임라인

`show pods`, `show pod <이름 또는 UID>`, `show slab`에서 종료된 프로세스와 파드의 흔적을 볼 수 있습니다. 이름만 같다고 연결하지 않고 Pod UID와 커널 근거를 함께 사용합니다. 흔적이 없으면 파드가 존재하지 않았다고 단정할 수 없습니다.

`state=dead`에는 현재 프로세스가 발견되지 않고 경로 흔적만 남은 후보도 포함됩니다. 모든 행이 실제 종료를 독립적으로 확인한 파드는 아닙니다. `confidence`와 `basis`를 함께 읽으며, 타임라인도 이를 삭제 사건이 아닌 `pod_residual`로 표시합니다.

```text
rrudrok show pods
rrudrok show pod <파드 이름>
rrudrok show --node <노드 이름> timeline
rrudrok show timeline pod_residual
rrudrok show timeline process_start
```

타임라인의 `CAPTURE_UTC`는 수집 기록의 시각입니다. `KERN_BOOT_NS`는 해당 노드가 부팅한 뒤 흐른 시간이며 다른 노드의 값과 직접 비교하면 안 됩니다. 프로세스 시작은 저장된 100Hz 값에서 환산하므로 10ms보다 세밀한 시각을 주장하지 않습니다. `UNKNOWN_TIME`은 종료 흔적을 발견했지만 종료·삭제 시각은 모르는 항목입니다. 메모리 주소를 시각처럼 표시하지 않습니다.
