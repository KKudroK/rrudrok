# Local host sharing and access lab

이 실험은 전용 로컬 VM의 `/var/lib/rrudrok-lab/`에 무해한 파일과 마운트를 만든다. 원본 VM 디스크는 보존하고 별도 qcow2 overlay에서 실행한다.

- `fixture.py`: RO/RW/O_PATH FD, namespace handle, device FD를 유지한다. 기존 runtime-control-sockets fixture가 실제 CRI wire pair를 별도 UNIX 큐에 보존하고 fork로 FD를 상속한다.
- `verify.py`: 독립 `/proc` oracle과 namespace·credential·마운트·FD 결과를 비교하고, 기존 프로세스/FD/socket/관계 결과와 구버전 baseline을 비교한다. 실제 파일 I/O 이력 또는 RPC sender를 정답으로 가정하지 않는다.

```sh
python3 tests/isolation-host-access/verify.py \
  outputs/isolation-host-access-lab target/debug/rrudrok
```

실행 자료는 `outputs/isolation-host-access-lab/`에 있다. `deploy.py`가 8개 Pod를 구성하고, `oracle.py`가 분석 입력과 별도로 namespace/status/maps/mountinfo/FD를 기록한다. `capture.py`는 지정한 수집기의 실행 파일로 PodDump 8건과 KernelDump 1건을 수집한다. `analyze.py`는 같은 덤프를 baseline과 현재 binary로 각각 분석한다. 최종 결과 디렉터리와 검증 결과는 `verification.json`을 기준으로 한다.

수집한 커널 메모리는 약 372 MiB이며 사용자 core를 합친 capture는 약 576 MiB다. 런타임 소켓의 CRI 큐 보존은 기존 시나리오와 같은 controlled replay이며 자연 회수율 측정이 아니다. 라이브 VM에서 실패한 조합과 synthetic-only 검증은 최종 보고서에서 구분한다.

수집기 검증: VM에서 사용한 실행 파일의 SHA-256은 이전에 지정된 source checkout에서 빌드한 파일과 일치한다. KernelDump build-info의 source hash는 현재 지정 checkout의 20개 파일과 일치한다. PodDump manifest에 내장된 provenance의 hash는 827개 중 826개가 현재 checkout과 일치하고 `src/main.rs` 1개가 불일치하므로 provenance를 완전한 현재 source 검증으로 주장하지 않는다. 실제 실행 파일 hash, manifest 및 source 비교 결과를 보존한다.
