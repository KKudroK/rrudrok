# Runtime control socket lab

`fixture.py`는 외부 클러스터에서 실행하지 않는 로컬 K3s 검증용입니다. `client`에 실험 VM의 containerd 소켓을 명시적으로 마운트하고, 별도 `worker`에 무해한 `/bin/sh` 명령을 실행합니다. `decoy`에는 경로·API 문자열만 둡니다.

`client`는 실제 CRI Version, Status, ExecSync(exit 0/7), Exec 응답을 얻습니다. 그 원본 요청·응답을 `/scenario/control.sock`의 양방향 수신 큐에 다시 넣고 읽지 않습니다. 이는 제어된 큐 보존 실험이며 자연 회수율 측정이 아닙니다. fork한 프로세스는 FD를 공유하고, 한 클라이언트는 내부 NUL·0xff를 포함한 abstract 이름을 사용합니다. 별도의 실제 containerd 연결에서는 Version 응답을 읽지 않아 요청이 사라진 경우를 확인합니다.

실행 자료는 `outputs/control-socket-lab/`에 보존됩니다.

- `vm/launch.json`, `vm/ssh_config`: 기존 디스크를 보존하는 QEMU overlay 환경
- `deploy.py`, `capture.py`: VM에 테스트 Pod를 생성하고 지정한 PodDump·KernelDump로 수집
- `captures/`: KernelDump 1개, client/worker/decoy PodDump 3개
- `scenario/oracle.json`: 검증 전용 정답. 분석기 입력에는 포함하지 않음
- `analysis-baseline/`, `analysis-verified/`: 같은 덤프의 변경 전·후 최종 결과
- `logs/`, `verification.json`: 실행 및 검증 기록

```bash
python3 tests/runtime-control-sockets/verify.py \
  outputs/control-socket-lab target/debug/rrudrok analysis-verified
```

검증기는 5개 호출, 종료 코드, 응답 의미, 대상 Pod, 공유 FD, abstract 이름, blob 해시, decoy와 자연 연결의 결과를 검사합니다. 기존 프로세스·FD·소켓·체인의 의미 필드도 비교합니다. SQLite 순번과 HashMap 순회에 따른 JSON 배열 pointer는 정규화합니다.

`crates/rrudrok-core/tests/fixtures/control_protocol/wire-*.bin`은 이 실험의 실제 containerd wire pair입니다. 별도의 합성 테스트가 나머지 CRI method, 누락·잘림·HPACK 문맥 유실·peer 충돌·자원 제한을 검사합니다.
