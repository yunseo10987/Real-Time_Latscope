# LatScope 실시간 지연 계산 — 작업 현황

LatScope(Lee et al., *ICT Express*, 2026)의 계층 간 지연 매칭을 사용자 공간 MySQL 에서
커널 내 eBPF 맵으로 옮기는 작업.

환경: Ubuntu 22.04.5 / 커널 5.14.0 (VirtualBox VM) / BCC 0.37 (소스 빌드)

---

## 파일

| 파일 | 내용 |
|---|---|
| `LatScope_real_time.md` | **설계 확정본.** 좌표계·알고리즘·훅 배치·검증 계획·미검증 가정 |
| `latscope_ebpf.py` | 전 계층 구현 **rev.2** (T1 · T2 · T6 · T7). 훅 8개, 실행 모드 3개 |
| `t1_proto.py` | T1 전용 프로토타입. **물리 검증 완료** |
| `verify_seq.py` | `write_seq` / `copied_seq` 취득 검증. **완료** |
| `ss_predict.py` | `ss` 로 T1 예상값을 계산해 대조 |

---

## 현재 상태

### 확정된 설계

- **좌표계 = raw TCP sequence number.** 계층별 누적 카운터도, ISN 정규화도 쓰지 않는다.
  소켓 계층은 `tp->write_seq` / `tp->copied_seq` 에서 E 를 얻는다.
  논문 2.4절의 "소켓 계층에는 시퀀스 번호 정보가 없다"는 전제를 뒤집은 것이며,
  그 결과 **옵저버를 흐름 도중에 attach 해도 정확**하다 (원본은 흐름 시작 전 attach 필수).
- **측정 범위 = Socket · TCP · IP 3계층** (T1, T2, T6, T7). 드라이버 계층은 원본에서
  별도 머신의 DPDK uprobe 가 담당하므로 제외.
- **매칭은 팬아웃당 1개.** 측정 단위가 바이트 경계가 아니라 앱 데이터 단위이기 때문.
  원본 구현과 동일한 동작이다.
- **지연값은 부호를 유지한다.** T7 은 블로킹 `recvmsg` 에서 음수가 정상이며,
  그 비율이 곧 "T7 이 계층 지연이 아니라 앱 대기 시간을 재고 있는 비율"이다.
  원본은 `abs()` 로 이를 은폐한다.
- **원본 MySQL `result` 테이블과의 행 단위 대조는 하지 않는다.** 외부 정답이 없으므로
  설계 10절의 대조군 실험과 내부 항등식으로 확증한다.

### 검증 완료 (T1)

`tc` 로 대역폭을 100 / 50 / 25 Mbit 로 묶었을 때 **T1 이 정확히 1 : 2 : 4** 로 나왔다.
대역폭에 반비례하는 양은 소켓 버퍼 대기 시간뿐이므로, 훅 지점과 매칭 로직이
물리적으로 옳다는 확증이다. 설계 9.1절.

단, 이는 **T1 이 계층 처리 지연이 아니라 sndbuf 백프레셔 큐잉 지연**이라는 뜻이기도
하다. T2(마이크로초대 스택 처리 지연)와 이질적인 양이므로 합산하면 안 된다.

### 다음 할 일

1. **BPF 프로그램 로드 확인** — 컴파일 단계의 매크로 제약은 rev.2.1 에서
   해소됐다 (아래 함정 참조). **검증기 통과는 미확인** — `--mode raw` 로 먼저 로드
2. **T2 검증** — `tc` 스윕에서 T1 은 1:2:4 로 변하고 **T2 는 변하지 않아야 한다**
   (음성 대조군, 설계 10.1)
3. **T6 검증** — `iptables` 규칙을 대량 투입하면 **T6 가 증가해야 한다**
   (양성 대조군, 설계 10.2). 반응하지 않으면 그 구간을 재고 있지 않은 것
4. **T7 아티팩트 격리** — 느린 수신자에서 `[27] 음수 지연` 이 0 이 되고 T7 이
   양수의 작은 값으로 나오는지 (설계 10.3)
5. **바이트 보존 / 매칭 회계 검사** — 종료 시 `last_E` 단조성과
   `Σfanout + (head−tail) + drop == peer push` 항등식 (설계 10.4, 10.5)
6. **RX 경로 경합** — `m_tcp_rx` 는 소프트IRQ 가 push, 프로세스 컨텍스트가 drain.
   `bpf_spin_lock` 은 kprobe 에서 불가하므로 fentry/fexit 이전 검토 (설계 9.2)
7. 관찰자 효과 정량화 — `--mode push/hist/raw` × `--no-counters` 6단계 분해 (설계 11)
8. 재전송 상황 (`tc netem`)

---

## 실행

```bash
# 정확성 검증 (원시값 방출 + CSV)
sudo python3 latscope_ebpf.py 5001 --csv all.csv -d 30

# 성능 측정 (커널 내 히스토그램, 방출 없음)
sudo python3 latscope_ebpf.py 5001 --mode hist -d 30

# 훅 비용 기준선 (drain 없음, 카운터 없음)
sudo python3 latscope_ebpf.py 5001 --mode push --no-counters -d 30

# T1 만 (검증된 경로)
sudo python3 t1_proto.py 5001 --csv t1.csv

# ss 대조 (iperf 가 도는 동안, 송신 측에서)
python3 ss_predict.py <상대IP> 5001
```

주요 인자: `--ring-depth`(K, 기본 1024) `--p-sock`(128) `--p-mid`(16)
`--max-flows`(64) `--max-samples`(500k) `--flow-samples`(16k) `--quiet`

**T1 · T2 는 송신 측에서, T6 · T7 은 수신 측에서** 측정된다.
한쪽 머신에서만 돌리면 그 방향의 구간만 나온다.

### 출력 읽는 법

- 요약의 `<<<` 표시는 0 이 아니면 결과를 의심해야 하는 카운터다
- `[20]~[23] P 소진` — 지연값이 부풀려진다. `--p-sock`/`--p-mid` 를 올릴 것
- `[24]~[26] T1/T2/T6 음수 지연` — 인과 위반. 심각
- `[27] T7 음수 지연` — 블로킹 `recvmsg`. 정상이지만 그 비율만큼 T7 의 정의가 오염됨
- `[38]/[39] overrun` — K 부족. 표본이 사라졌으므로 재취득
- `[40] E<B`, `[41] head<tail` — 하나라도 0 이 아니면 그 실행은 폐기
- `!! perf 이벤트 유실` — 통계가 편향됨. `--mode hist` 로 전환

### tc 검증 재현

```bash
sudo sysctl -w net.core.wmem_max=8388608     # 양쪽 머신
sudo sysctl -w net.core.rmem_max=8388608

sudo tc qdisc add dev <IF> root tbf rate 100mbit burst 64kb latency 2s
iperf3 -c <상대IP> -p 5001 -t 30 -l 128K -w 2M
# rate 를 50mbit, 25mbit 로 바꿔가며 반복
#   -> T1 이 1 : 2 : 4 여야 하고, T2 는 변하지 않아야 한다
sudo tc qdisc del dev <IF> root
```

`-l` 과 `-w` 를 회차마다 동일하게 유지할 것. `ss -tim` 의 `tb` 값이 같아야 유효하다.

---

## 원본 코드에서 확인한 사실

`unist-n2sl/LatScope` 를 직접 읽고 확인한 것들. 설계 판단의 근거가 된다.
행 단위 대조는 하지 않기로 했으나, 아래 관찰은 설계 결정의 근거로 유효하다.

- **커널 측 훅은 6개뿐이고 드라이버 훅은 없다.** T3/T5 는 하이퍼바이저에서 도는
  별도 DPDK uprobe (`virtio_dev_tx/rx_*`, `mlx5_*`) 가 담당한다
- **ISN 을 저장하지 않는다.** 논문 서술과 달리 코드는 관측 시작 시점부터의 상대 누적이다
- **팬아웃 상황에서도 매칭은 항상 1개.** 두 포인터 머지의 세 번째 줄이
  커버된 레코드를 건너뛴다 (논문 Discussion 의 O(n) 최적화)
- **`__get_diff_ts__` 가 `abs()` 를 씌운다.** 수신 소켓 타임스탬프가 kprobe **진입**
  시각이라 블로킹 `recvmsg` 에서 음수가 나오는데, 그게 양수로 뒤집혀 T7 에 섞인다
- **저장소에 훅 세트가 두 벌 있고 서로 다르다.** `conf/function_info.yaml` 은
  `tcp_transmit_skb`/`ip_finish_output2`/`ip_rcv` 를, `metric_measure_vm/ebpf_code.py` 는
  `tcp_sendmsg`/`ip_local_out`/`ip_local_deliver` 를 가리킨다.
  후자로는 `sock_sendmsg → tcp_sendmsg` 가 동기 호출이라 T1 이 0 에 가까워야 하고,
  논문의 T1 = 25.2 ms 가 설명되지 않는다. **`tc` 스윕으로 전자가 옳음이 확인됐다**

---

## 알려진 함정

작업 중 실제로 부딪힌 것들.

### 환경 · 검증기

- **kprobe 에서 `bpf_spin_lock` 불가** — 맵 value 에 lock 필드가 있기만 해도 로드 실패
- **BCC 는 매크로 안의 맵 함수를 재작성하지 못한다** — `NAME.lookup()` 이 `#define`
  몸통에 있으면 `cannot use map function inside a macro`. 맵별 getter 는
  Python 문자열 생성으로 만들 것 (rev.2 첫 로드에서 실제 발생)
- **per-CPU 맵 value 한계 32 KB** — `ring_scratch` 가 `BPF_PERCPU_ARRAY` 라
  `--ring-depth` 는 1024 가 상한 (로드 전 검사됨)
- **맵에서 꺼낸 포인터는 스칼라** — kretprobe 에서 stash 한 `sk` 는
  `bpf_probe_read_kernel` + `offsetof` 로 명시적으로 읽어야 한다
- **`sk->sk_num` 은 BCC 가 오프셋을 틀린다** — `sk_portpair >> 16` 으로 우회
- **`__tcp_transmit_skb`/`ip_finish_output2` 는 static 함수** — `PT_REGS_PARMn` 이
  맞는다는 보장은 ABI 가 아니라 컴파일러 결정에 의존. 커널 빌드마다 재확인
- **`iperf3 -w` 가 `net.core.wmem_max` 에 잘린다** — sysctl 을 양쪽 머신에서 올릴 것
- **T1 은 송신 측 측정** — 수신 측에서 돌리면 `sock_sendmsg` 가 안 떠서 샘플이 0

### 패킷 파싱

- **전송 헤더 위치는 훅마다 다르다** — `network_header + ihl` 로 직접 계산할 것
- **`tot_len==0` 폴백에 `skb->len` 을 쓰면 안 된다** — `tcp_v4_rcv` 진입 시점에는
  IP 헤더가 이미 pull 되어 있다. `skb->tail − skb->network_header` 를 쓸 것
- **IP 단편은 배제해야 한다** — 2번째 이후 단편에 TCP 헤더가 없어 오독 가능

### 회계 · 대칭성

- **SYN/FIN 은 payload 없이 시퀀스 1 을 소비한다** — TCP TX 와 IP TX 의 선별 조건이
  달라지면 고아 레코드가 남아 플로우별 첫 T2 표본이 오염된다
- **지연값을 u64 로 뺄셈하면 안 된다** — T7 은 음수가 정상이며 감싸면 통계가 파괴된다
- **진단 카운터는 per-CPU 여야 한다** — 공유 배열을 패킷마다 갱신하면 값이 유실되고
  측정 경로에 캐시라인 경합이 생긴다 (관찰자 효과를 재려는 도구가 스스로 만든 것)
- **`sendfile`/`splice` 는 `sock_sendmsg` 를 타지 않는다** — T1 의 적용 범위 제한