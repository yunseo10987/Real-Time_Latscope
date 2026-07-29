# LatScope 계층 간 지연 계산을 eBPF 맵으로 이전

**기준 구현: `latscope_ebpf.py` rev.2.** 이 문서와 코드가 어긋나면 코드가 옳다.
rev.1 에서 고친 결함은 부록 B 에 남긴다.

---

## 1. 목표

원본 LatScope는 각 계층의 (누적 바이트, 타임스탬프)를 MySQL에 넣고, 사용자 공간 analyzer가 SQL로 매칭해 지연을 구한다. 매칭 시도마다 쿼리가 발생하는 것이 오버헤드의 실체다.

**후킹 포인트는 그대로 두고, 매칭 연산만 커널 내 eBPF 맵으로 옮긴다.**

측정 구간은 T1(TX Socket→TCP), T2(TX TCP→IP), T6(RX IP→TCP), T7(RX TCP→Socket) 네 개. 드라이버 계층(T3/T5)은 원본에서 별도 머신의 DPDK uprobe가 담당하므로 제외한다. 네트워크 구간(T4)은 기존 XDP 동기화가 담당한다.

**원본 MySQL `result` 테이블과의 행 단위 대조는 하지 않는다.** 따라서 외부 정답이 없고, 정확성은 물리적 예측의 반증 가능성으로만 확보한다 — 10절이 그 설계다. 이것은 축소가 아니라 부담의 증가이며, 논문에서 방어해야 하는 지점이다.

---

## 2. 원본과 무엇이 다른가

| | 원본 | 본 설계 |
|---|---|---|
| 매칭 위치 | 사용자 공간 MySQL | 커널 eBPF 맵 |
| 좌표계 | 계층별로 0부터 세는 누적 바이트 | **raw TCP sequence number** |
| 옵저버 attach | 흐름 시작 전 필수 | 제약 없음 |
| 매칭 알고리즘 | 두 포인터 머지 | 동일 (링 버퍼로 스트리밍화) |
| 팬아웃당 매칭 | 1개 | 1개 (동일) |
| 지연값 부호 | `abs()` 로 뒤집음 | **부호 유지**, 음수 표본을 따로 계수 |
| 집계 | 사용자 공간 | 커널 내 히스토그램(`--mode hist`) 또는 원시값 방출(`--mode raw`) |

알고리즘은 같다. 저장 위치와 좌표계가 바뀌고, **음수 지연을 은폐하지 않는다**는 점이 추가로 다르다. 원본의 `__get_diff_ts__` 가 `abs()` 를 씌우는 것은 T7 에서 블로킹 `recvmsg` 아티팩트를 양수로 위장한다 (9.2절).

---

## 3. 좌표계 — raw sequence number

계층마다 누적 바이트를 따로 세지 않고, TCP 시퀀스 번호를 그대로 쓴다. 커널이 연결마다 유지하는 하나의 번호 축이므로 계층 간 정렬이 저절로 맞는다.

| 계층 | E (구간의 끝) |
|---|---|
| Socket TX | `tp->write_seq` (kretprobe 시점) |
| Socket RX | `tp->copied_seq` (kretprobe 시점) |
| TCP TX | `TCP_SKB_CB(skb)->end_seq` |
| IP TX / IP RX / TCP RX | 패킷 헤더의 `seq + payload_len` |

`payload_len` = `ip_total_length − ihl×4 − tcp_doff×4`

**검증 완료** (커널 5.14, `verify_seq.py`): `sock_sendmsg`/`sock_recvmsg` kretprobe 시점에 `write_seq`/`copied_seq`가 반환 바이트만큼 정확히 전진하며, BPF에서 읽을 수 있다.

> 논문 2.4절은 "소켓 계층에는 시퀀스 번호 정보가 없다"고 전제하지만, 커널 소켓 구조체가 이를 보유하고 있다. 이것이 원본과의 핵심 차이다.

**ISN 정규화는 하지 않는다.** 매칭은 두 E의 뺄셈 부호만 보므로, 양쪽에서 같은 상수(ISN)를 빼도 결과가 같다. 하는 일이 없는데 "SYN을 관측해야 한다"는 제약만 만든다.

**랩어라운드**는 모든 비교를 `(s32)` 부호 뺄셈으로 처리한다.

---

## 4. 자료구조

계층·방향별로 맵을 하나씩 둔다. Key는 4-tuple을 **(로컬, 원격)으로 정규화**한 것이다.

```c
/* 12 바이트. 방향에 무관하게 (로컬, 원격). 그래야 소켓에서 뽑은 키와
   패킷에서 뽑은 키가 같아진다. 포트는 호스트 오더로 통일. */
struct flow_key {
    __be32 laddr, raddr;
    u16    lport, rport;
};

struct rec {                      /* 16 바이트 */
    u32 B;                        /* 직전 레코드의 E. 불변식 검증용 */
    u32 E;                        /* raw TCP sequence number */
    u64 ts;
};

/* 이웃이 자기 링을 읽는 계층 */
struct ring_value {
    u32 head, tail;
    u32 last_E;                   /* 마지막으로 받아들인 E */
    u8  seq_init;
    u8  _pad[3];
    u64 drop_cnt, discard_cnt, invariant_cnt;
    struct rec ring[K];
};

/* 아무도 자기 링을 읽지 않는 종점 (TX 의 IP, RX 의 Socket) */
struct state_value {
    u32 last_E;
    u8  seq_init;
    u8  _pad[3];
    u64 discard_cnt;
};
```

rev.1 문서의 단일 `layer_value` 를 둘로 나눈 것이다. 종점 계층에 `ring[K]` 를 두면 flow 당 수십 KB 를 쓰지 않는 데 쓴다.

**키 정규화** — rev.1 문서는 계층별로 sport/dport 를 뒤집는 표를 두었는데, 코드는 (로컬, 원격) 정규화 한 가지로 통일한다.

| | laddr / lport | raddr / rport |
|---|---|---|
| 소켓 훅 | `sk->sk_rcv_saddr` / `sk->sk_portpair >> 16` | `sk->sk_daddr` / `bpf_ntohs(sk->sk_dport)` |
| 패킷 TX (`ip_finish_output2`) | 헤더 `saddr` / `sport` | 헤더 `daddr` / `dport` |
| 패킷 RX (`ip_rcv`, `tcp_v4_rcv`) | 헤더 `daddr` / `dport` | 헤더 `saddr` / `sport` |

주소는 양쪽 다 `__be32` 라 변환이 필요 없다. 포트는 전부 호스트 오더. `sk_num` 은 BCC 리라이터가 오프셋을 틀리므로 `sk_portpair >> 16` 으로 우회한다 (리틀엔디언 전제 — 12절).

**맵 목록**

| 맵 | 값 타입 | 링을 읽는 이웃 | 산출 |
|---|---|---|---|
| `m_sock_tx` | `ring_value` | TCP TX | **T1** |
| `m_tcp_tx` | `ring_value` | IP TX | **T2** |
| `m_ip_tx` | `state_value` | — | (TX 종점) |
| `m_ip_rx` | `ring_value` | TCP RX | **T6** |
| `m_tcp_rx` | `ring_value` | Socket RX | **T7** |
| `m_sock_rx` | `state_value` | — | (RX 종점) |

**K 는 네 링에 균일하다** (기본 1024 = **상한**, `--ring-depth`; 상한의 근거는 9.2 의 per-CPU 한계). rev.1 문서는 계층쌍별로 1024/256 을 지정했는데, `drain()` 이 `struct ring_value *` 하나를 받는 제네릭 함수여야 하므로 깊이를 타입에 넣으면 링 타입마다 함수를 복제해야 한다. 균일 K 의 비용은 flow 당 약 64 KB (해시 맵은 선할당되므로 `--max-flows 64` 에서 4 개 링 × 64 × 16 KB ≈ 4 MB) 로, 링이 부족해 조용히 유실되는 위험보다 싸다. 부족/과잉은 `[38]`/`[39]` 와 `head−tail` 로 감시한다.

> **K 산정 근거**: 링에 동시에 존재할 수 있는 레코드 수 = (in-flight 바이트) / (레코드당 바이트 granularity). 소켓 링은 write 단위(수십 KB~)라 1024 가 과분하고, TCP/IP 링은 skb 단위(MTU~64 KB GSO)라 고 BDP 에서 부족해질 수 있다. **샘플링을 쓰지 않으므로** granularity 가 곧 패킷 단위이며, 이것이 K 를 지배한다.

**P (drain 루프 상한)는 계층별로 다르다.**

| pair | P | 근거 |
|---|---|---|
| T1, T7 | 128 (`--p-sock`) | 소켓 인접. write 1개가 여러 skb 로 갈라지거나(1:N) 여러 write 가 한 GSO skb 로 묶여(N:1) 팬아웃이 크다 |
| T2, T6 | 16 (`--p-mid`) | TCP↔IP 는 skb 1:1 이 정상. 16 을 넘으면 그 자체가 이상 신호 |

`drain()` 은 `p_max` 를 인자로 받고 `always_inline` 이라 호출부의 상수가 접힌다. 루프는 **전개하지 않는다** — 커널 5.3 이상의 검증기는 bounded loop 를 직접 시뮬레이션하며, `i < P_MAX`(컴파일 타임 상수)가 상한을 보장한다. 전개하면 2×128 + 2×16 반복이 네 호출 지점에 펼쳐져 프로그램 크기만 커진다 (rev.1 은 네 호출부 모두 128 을 전개했다).

---

## 5. 알고리즘

### push — 자기 ring에 기록

```c
/* 반환 0 이면 drain 을 건너뛴다 */
static int ring_push(struct ring_value *v, u32 E, u64 ts, u32 disc_idx)
{
    u32 B;
    if (!v->seq_init) {
        v->seq_init = 1;
        B = E;                                  /* 첫 레코드는 하한을 모름 */
    } else if ((s32)(E - v->last_E) <= 0) {
        v->discard_cnt++;                       /* 재전송 · 리오더링 */
        bump(disc_idx);
        return 0;
    } else {
        B = v->last_E;
    }
    v->ring[v->head & (K - 1)] = (struct rec){ B, E, ts };
    v->last_E = E;
    v->head++;
    return 1;
}
```

**push가 실패하면 drain을 건너뛴다.** 재전송이면 `self_E`가 과거값이라, 백로그가 남아 있을 때 잘못된 매칭을 만들 수 있다.

### drain — 이웃 ring을 확인

```c
static void drain(ctx, struct ring_value *peer, struct flow_key *k,
                  u8 pair, u32 pi, u32 self_E, u64 self_ts,
                  u64 self_ts_ret, u32 p_max)
{
    /* (1) 찢어진 상태 감지. head < tail 은 어떤 정상 경로로도 못 나온다. */
    if ((s32)(peer->head - peer->tail) < 0) { bump(C_TORN); return; }

    /* (2) overrun 보정. 발생 횟수와 유실 레코드 수를 따로 센다. */
    if (peer->head - peer->tail > K) {
        u32 lost = peer->head - peer->tail - K;
        peer->drop_cnt += lost;
        bump(C_OVERRUN); bump_n(C_OVERRUN_RECS, lost);
        peer->tail = peer->head - K;
    }

    /* (3) 두 포인터 머지. 가장 오래된 레코드 하나만 값을 낸다. */
    for (u32 i = 0; i < p_max; i++) {
        if (peer->tail == peer->head) break;
        struct rec *r = &peer->ring[peer->tail & (K - 1)];
        if ((s32)(self_E - r->E) < 0) break;              /* 아직 못 넘음 */
        if ((s32)(self_E - r->B) < 0) {                   /* 불변식 위반 */
            peer->invariant_cnt++; bump(C_INVARIANT);
        }
        if (!found) { matched_ts = r->ts; matched_E = r->E; found = 1; }
        peer->tail++; fanout++; used++;
    }

    /* (4) P 소진 판정: 한도를 다 쓴 뒤에도 "지금 매칭 가능한" 레코드가
           남은 경우만. tail != head 만 보면 정당하게 남은 레코드까지 센다. */
    if (used == p_max && peer->tail != peer->head &&
        (s32)(self_E - peer->ring[peer->tail & (K-1)].E) >= 0)
        bump(C_PEXH_BASE + pi);

    if (!found) return;

    /* (5) 부호 있는 뺄셈. u64 로 감싸면 T7 통계가 파괴된다. */
    s64 lat = (s64)(self_ts - matched_ts);
    if (lat < 0) bump(C_NEG_BASE + pi);
    bump(C_MATCH_BASE + pi);
    /* MODE_HIST 면 hist_add(), MODE_RAW 면 perf_submit() */
}
```

**매칭은 항상 1개다.** 팬아웃이 있어도 가장 오래된 레코드 하나만 값을 낸다. 측정 단위가 바이트 경계가 아니라 앱 데이터 단위이기 때문이다 — T1은 "write 하나가 TCP로 다 내려가는 시간", T7은 "read 하나로 전달되기까지의 시간". 원본과 동일한 동작이다.

**지연값은 부호가 있다.** T7 의 `self_ts` 는 `sock_recvmsg` **진입** 시각이므로 블로킹 수신에서는 데이터 도착보다 앞선다. 즉 음수가 정상적으로 발생하며, 그 비율(`[27]`)이 곧 "T7 이 계층 지연이 아니라 애플리케이션 대기 시간을 재고 있는 비율"이다. 원본처럼 `abs()` 를 씌우거나 rev.1 처럼 u64 로 감싸면 이 정보가 사라진다.

**B는 알고리즘에 쓰지 않는다.** ring이 순서대로만 쌓이므로 하한은 자동으로 만족된다. `struct rec` 의 정렬 패딩 자리라 담아도 크기가 같아, 불변식 검증용으로 넣어둔다 — 위반은 `[40]` 으로 나타나며, 0 이 아니면 좌표계나 파싱이 틀린 것이다.

---

## 6. 훅 배치와 이벤트 선별

| 방향 | 훅 순서 | 함수 | 드레인 대상 | P |
|---|---|---|---|---|
| **TX** | Socket | `sock_sendmsg` (kretprobe, ts는 진입 시각) | — | — |
| | TCP | `__tcp_transmit_skb` | `m_sock_tx` → **T1** | 128 |
| | IP | `ip_finish_output2` | `m_tcp_tx` → **T2** | 16 |
| **RX** | IP | `ip_rcv` | — | — |
| | TCP | `tcp_v4_rcv` | `m_ip_rx` → **T6** | 16 |
| | Socket | `sock_recvmsg` (kretprobe, ts는 진입 시각) | `m_tcp_rx` → **T7** | 128 |

함수 이름은 `/proc/kallsyms` 에서 해석한다 (`__tcp_transmit_skb` / `tcp_transmit_skb`).

**원리**: 인과적으로 나중에 처리되는 계층이, 먼저 처리된 계층의 ring을 자기 E로 드레인한다. 이 배치 덕분에 한 계층의 ring을 읽는 이웃은 항상 하나뿐이고, 따라서 tail도 하나면 된다.

### 6.1 이벤트 선별은 계층 간에 대칭이어야 한다

**이것이 rev.1 의 실질적 버그였다.** TCP TX 는 `end_seq != seq` 로 제어 패킷을 걸렀는데, SYN/FIN 은 payload 없이 시퀀스를 1 소비하므로 이 조건을 통과한다. 반면 IP TX 는 `payload == 0` 으로 SYN/FIN 을 버린다. 결과적으로 SYN 레코드가 `m_tcp_tx` 에 고아로 남고, **첫 데이터 패킷의 T2 드레인이 그것을 "가장 오래된 레코드"로 집어가 플로우별 첫 T2 표본이 SYN 전송 시각부터 측정된다.**

rev.2 의 선별 규칙:

| 훅 | 배제 조건 | 카운터 |
|---|---|---|
| TCP TX | `end_seq == seq` (순수 ACK) | `[31]` |
| TCP TX | `skb->len == 0 && end_seq − seq == 1` (SYN/FIN) | `[35]` |
| IP TX / IP RX / TCP RX | `payload_len == 0` | `[32]`~`[34]` |
| 패킷 3개 훅 공통 | IP 단편 (`frag_off != 0 \|\| MF`) | `[36]` |

SYN/FIN 조건을 `skb->len == 0` 단독이 아니라 `&& end_seq − seq == 1` 로 좁힌 이유: `__tcp_transmit_skb` 진입 시점에 TCP 헤더가 아직 push 되지 않아 `skb->len` 이 payload 길이라는 가정(12절)이 혹시 틀려도 실데이터를 버리지 않게 하기 위함이다. 데이터에 FIN 이 피기백된 마지막 세그먼트는 E 가 IP 계층보다 1 크므로 그 레코드 하나만 T2 매칭이 안 된다 (플로우당 1 표본, 무시 가능).

### 6.2 패킷 헤더 파싱 규칙

- 네트워크 헤더 위치는 세 훅 모두 `skb->head + skb->network_header` 로 유효하다.
- **전송 헤더는 훅마다 설정 시점이 달라 신뢰할 수 없으므로** `network_header + ihl` 로 직접 계산한다.
- **단편은 배제한다.** 2번째 이후 단편에는 TCP 헤더가 없어 `doff` 검사를 우연히 통과하면 쓰레기 레코드가 들어가고, 첫 단편도 payload 회계가 TCP 계층과 어긋난다. TCP 에서는 MSS 클램프 때문에 거의 없어야 하므로 `[36]` 이 0 이 아니면 그 자체가 조사 대상이다.
- **`ip_total_length == 0` 폴백에 `skb->len` 을 쓰면 안 된다.** `tcp_v4_rcv` 진입 시점에는 `ip_local_deliver_finish` 가 IP 헤더를 이미 pull 해서 `skb->len` 이 IP total length 가 아니다. `skb->tail − skb->network_header` 가 세 훅에서 모두 옳다 (rev.1 의 잠재 버그). 폴백 사용 횟수는 `[37]` 로 센다 — E 값이 헤더가 아닌 곳에서 나온 표본의 수이므로 0 이 아니면 기록해야 한다.

### 6.3 원본 저장소의 훅 불일치

`conf/function_info.yaml` 은 위 표와 같은 함수를 나열하지만, `metric_measure_vm/ebpf_code.py` 는 `tcp_sendmsg`/`ip_local_out`/`ip_local_deliver` 를 하드코딩한다. 후자로는 `sock_sendmsg → tcp_sendmsg` 가 동기 호출이라 T1 이 0 에 가깝게 나오고, 논문의 T1 = 25.2 ms 가 설명되지 않는다. 위 표는 YAML 쪽(물리적으로 의미 있는 쪽)을 채택한 것이며, **9.1절의 `tc` 스윕으로 이쪽이 옳다는 것이 확인되었다.** 원본과 대조하지 않기로 했으므로 이 항목은 더 이상 미확인 사항이 아니라 "원본 저장소에 대한 관찰"로 남긴다.

---

## 7. 결과 출력과 실행 모드

컴파일 타임 상수 `MODE` 로 방출 경로를 바꾼다. rev.1 은 방출을 끌 수 없어 11절의 관찰자 효과 실험이 불가능했다.

| 모드 | push | drain | 방출 | 용도 |
|---|---|---|---|---|
| `raw` | O | O | `perf_submit` 매 매칭 | 정확성 검증, CSV |
| `hist` | O | O | 커널 내 히스토그램 | 성능 측정, 장시간 |
| `push` | O | **X** | 없음 | 훅 비용 기준선 |

`--no-counters` 는 진단 카운터를 컴파일 타임에 제거한다 (세 모드 모두와 조합 가능).

### 7.1 커널 내 히스토그램 (`hist`)

```c
struct hist_key { struct flow_key flow; u8 pair; u8 _pad[3]; };  /* 16 B */
struct hist_val {
    u64 n, neg, sum, min, max, fanout_sum, fanout_max;
    u64 b[160];
};                                                               /* 1336 B */
```

**플로우를 키에 넣는 이유**: 논문의 주요 결과(다중 플로우 경쟁, 우선순위·버퍼 크기 튜닝)가 전부 플로우 단위 비교라, 전역 집계로는 재현할 수 없다. `raw` 모드도 플로우별로 집계한다 — `iperf3` 는 제어 연결과 데이터 연결이 같은 포트를 쓰므로 전역 합산은 저속 연결을 섞는다.

**버킷은 log2 + 하위 2비트** (옥타브당 4칸, 버킷 폭 18.9%). 순수 log2 는 2배 간격이라 논문 Table 1 의 25.2 ms 와 12.4 ms 가 인접 버킷에 섞인다 — 현재 해상도에서는 slot 98 과 93 으로 분리된다. 160 칸이면 표현 범위 상한이 962 초다.

**백분위는 버킷 하한이 아니라 기하 중심**(하한 × 2^⅛)으로 환산한다. 하한을 쓰면 버킷 폭만큼 체계적으로 낮게 나온다 (모의에서 −5~−9% → +0.2~+2.9%).

`n`, `neg`, `sum`, `min`, `max`, `fanout_*` 은 버킷과 무관하게 정확하다. 즉 **평균과 음수 비율은 해상도 손실이 없다.**

### 7.2 원시값 방출 (`raw`)

`perf_submit` 으로 `(pair, peer_ts, self_ts, self_ts_ret, lat, 4-tuple, peer_E, self_E, fanout)` 을 낸다. `lat` 은 부호 있는 `s64`.

- **유실 콜백을 등록한다.** rev.1 은 등록하지 않아 표본이 조용히 사라졌다. 유실이 있으면 요약에 경고를 찍고, 통계가 편향되었음을 명시한다.
- 백분위 표본은 **예비수조 표집**(algorithm R)으로 상한을 둔다. pair 별 기본 500k, 플로우별 16k. 표본 상한별 p50 상대오차(지수분포 모의): 4096 → 최대 4.6%, 16384 → 2.5%, 65536 → 1.0%. `n`/평균/최소/최대/음수 개수는 상한과 무관하게 정확하다.
- `self_ts_ret` 은 `sock_recvmsg` **반환** 시각이다. T7 을 진입 기준과 반환 기준으로 각각 계산해 병기하며, 그 차이가 곧 블로킹 아티팩트의 크기다 (10.3절).

### 7.3 플로우별 링 상태 출력

종료 시 6 개 맵을 사용자 공간에서 직접 읽어 flow 당 `last_E / head / tail / drop_cnt / discard_cnt / invariant_cnt` 를 낸다. rev.1 은 이 값들을 커널에서 세기만 하고 읽지 않아 계측이 사문화되어 있었다. `last_E` 는 10.4절의 바이트 보존 검사 입력이다.

---

## 8. 진단 계측

카운터는 **per-CPU 배열 + `lock_xadd`** 다. rev.1 은 공유 `BPF_ARRAY` 를 패킷마다 비원자 갱신해 (a) 값이 유실되고 (b) 측정 경로에서 CPU 간 캐시라인 경합을 만들었다 — 관찰자 효과를 정량화하려는 도구가 스스로 만든 오버헤드다.

C 의 `#define` 순서와 사용자 공간 이름 배열은 **로드 전에 자동 검증**한다. 어긋나면 진단 출력 전체가 거짓이 되므로.

| 인덱스 | 내용 | 0 이 아니면 |
|---|---|---|
| `[0]`~`[11]` | 훅별 push / discard | discard 는 재전송·리오더링. 정상 범위 |
| `[12]`~`[15]` | T1/T2/T6/T7 match | 표본 수 |
| `[16]`~`[19]` | peer 링 없음 | 한쪽 방향만 관측 중이거나 attach 순서 문제 |
| `[20]`~`[23]` | P 소진 | **오류.** 잔여 백로그를 다음 이벤트가 자기 것으로 매칭해 지연값이 부풀려진다. P 를 올려야 한다 |
| `[24]`~`[27]` | 음수 지연 | T7 은 정상(블로킹 수신). **T1/T2/T6 는 인과 위반이므로 심각** |
| `[28]`~`[30]` | 훅별 헤더 파싱 실패 | 파싱 전제가 깨졌다 |
| `[31]`~`[34]` | 훅별 payload 0 | 순수 ACK. 정상 |
| `[35]` | SYN/FIN 스킵 | 플로우당 2 내외가 정상 |
| `[36]` | IP 단편 스킵 | TCP 에서는 나오지 않아야 한다 |
| `[37]` | `tot_len` 폴백 사용 | E 가 헤더 밖에서 나온 표본 수 |
| `[38]` / `[39]` | overrun 발생 / 유실 레코드 | K 부족. 표본이 사라졌으므로 결과 재취득 |
| `[40]` | 불변식 위반 `E < B` | **좌표계나 파싱이 틀렸다** |
| `[41]` | `head < tail` | **9.2절 RX 경합이 실제로 발현했다** |
| `[42]`~`[44]` | 엔트리 생성 / scratch / hist 실패 | `--max-flows` 부족 |

`[28]`~`[30]`, `[35]`~`[44]` 는 0 이 아니면 요약에 `<<<` 로 표시한다.

---

## 9. 검증 현황

### 9.1 완료

**seq 필드 취득** — `verify_seq.py`, 커널 5.14.0 / BCC 0.37

- `sock_sendmsg` kretprobe 시점에 `tp->write_seq` 가 반환 바이트만큼 정확히 전진 (일치율 100%)
- `sock_recvmsg` kretprobe 시점에 `tp->copied_seq` 동일 (100%)

**T1 물리적 정합성** — `t1_proto.py` (훅 2개, 링 1개, 락 없음, 단일 flow)

| 검증 | 결과 |
|---|---|
| 자릿수 | 밀리초대. `tcp_sendmsg` 를 잡았다면 마이크로초여야 하므로 `__tcp_transmit_skb` 가 옳은 훅 |
| `ss` 대조 (`ss_predict.py`) | `notsent / 전송률` 예측값과 자릿수 일치 |
| 블록 크기 의존성 | `iperf3 -l` 을 128K → 8K 로 줄이자 예측대로 차이 감소 |
| **`tc` 대역폭 스윕** | **T1 이 정확히 반비례 (1 : 2 : 4)** |

마지막 항목이 결정적이다. 대역폭에 반비례하는 양은 소켓 버퍼 대기 시간뿐이므로, 매칭이 올바른 레코드를 짝짓고 있음이 확인된다. 전제로 `iperf3 -w` 로 송신 버퍼를 고정해 자동 튜닝을 껐다 (`ss -tim` 의 `tb` 값이 세 회차에서 동일한지 확인).

`ss` 대조의 남은 차이는 두 가지로 설명된다. 첫째, `ss` 는 임의 시점의 `notsent` 만 보므로 **write 자신의 크기를 빼먹는다**. 둘째, 작은 write 를 쓰면 여러 write 가 한 GSO skb 로 묶여 팬아웃이 생기는데, 본 설계는 그중 **가장 오래된 레코드**로 매칭하므로 `(fanout − 1) × write크기 / 전송률` 만큼 더 크게 나온다. 둘 다 `ss` 근사가 모델링할 수 없는 부분이며, 본 측정이 더 정확하다.

> **T1 이 무엇을 재는가.** `ts` 가 `sock_sendmsg` 진입 시각이고 E 가 반환 시점의 `write_seq` 이므로, write 가 버퍼 공간을 기다리며 블로킹한 시간이 전부 T1 에 들어간다. `tc` 스윕에서 1:2:4 가 나온 것이 그 증거다. **즉 T1 은 계층 처리 지연이 아니라 sndbuf 백프레셔 큐잉 지연이다.** T2/T6(마이크로초대 스택 처리 지연)와 이질적인 양이므로 합산하거나 같은 축에 놓으면 안 되며, 논문에서 이 정의를 먼저 밝혀야 한다.

### 9.2 확인된 제약

**kprobe 프로그램은 `bpf_spin_lock` 을 쓸 수 없다.** 검증기의 `check_map_prog_compatibility()` 가 `is_tracing_prog_type()` 에 걸리는 프로그램 타입을 거부한다. `BPF_PROG_TYPE_KPROBE` 가 여기 포함되며, **락을 호출하지 않아도 맵 value 에 lock 필드가 있다는 것만으로 로드가 실패한다.**

**RX 경로에는 실제 경합이 있다 (미해결).** rev.1 문서는 "`sock_sendmsg → __tcp_transmit_skb → ip_finish_output2` 가 같은 CPU 의 동기 체인이라 경합이 없다"고 방어했는데, **이 논거는 TX 에만 적용된다.** `m_tcp_rx` 는 소프트IRQ 컨텍스트(`tcp_v4_rcv`)가 push 하고 프로세스 컨텍스트(`sock_recvmsg` kretprobe)가 drain 한다. 단일 flow·단일 CPU 여도 소프트IRQ 가 프로세스 컨텍스트의 `tail` 갱신을 선점할 수 있으므로 경합은 가설이 아니라 상시 존재한다. `m_ip_rx`(T6)는 `ip_rcv`/`tcp_v4_rcv` 가 같은 소프트IRQ 호출 체인이므로 해당하지 않는다.

현재는 `[41]` 로 **징후만 감지**하고 감지된 이벤트는 버린다. **T7 은 이 문제가 해결될 때까지 잠정값이다.** 대안:

- **fentry/fexit** (`BPF_PROG_TYPE_TRACING`) — `is_tracing_prog_type()` 목록에 없어 통과할 가능성이 있다. fexit 는 진입 인자와 반환값을 한 프로그램에서 받으므로 kprobe/kretprobe 쌍과 stash 맵도 함께 불필요해진다
- **락 없는 SPSC** — 생산자 1개(자기 훅), 소비자 1개(이웃 훅) 구조라 이론적으로 가능. BPF 의 메모리 순서 보장을 확인해야 한다

**맵에서 꺼낸 포인터는 검증기가 스칼라(`inv`)로 취급한다.** kretprobe 는 인자를 받을 수 없어 `sk` 포인터를 맵에 stash 했다 꺼내 쓰는데, 그 순간 포인터 출처(provenance)가 사라져 BCC 의 자동 rewrite 가 걸리지 않는다.

```c
bpf_probe_read_kernel(&E, sizeof(E),
    (void *)(s->sk + offsetof(struct tcp_sock, write_seq)));
```

**`sk->sk_num` 은 BCC 리라이터가 오프셋을 틀린다.** 익명 union 안의 익명 struct 멤버이기 때문이다. `sk->sk_portpair >> 16` 으로 우회한다 (원본 LatScope 도 같은 방식).

**BCC rewriter 는 매크로 전개 위치의 맵 함수 호출을 재작성하지 못한다.** `NAME.lookup()` 류가 `#define` 몸통에 있으면 `cannot use map function inside a macro` 로 컴파일이 실패한다 — **실기기 첫 로드에서 확인** (rev.2 의 `DEFINE_RING_MAP`/`DEFINE_STATE_MAP` 이 정확히 이 경우였고, rev.1 도 같은 구조였으나 한 번도 로드된 적이 없어 드러나지 않았다). 계층별 맵 getter 는 C 매크로가 아니라 **Python 문자열 생성**으로 만들어 삽입한다 (rev.2.1).

**per-CPU 맵 value 는 32 KB 를 넘을 수 없다.** 커널 per-CPU 할당자 한계(`PCPU_MIN_UNIT_SIZE` = 32 KB) 때문이다. `ring_scratch` 가 `BPF_PERCPU_ARRAY(struct ring_value)` 이므로 `40 + 16·K ≤ 32768`, 2의 거듭제곱 제약과 합치면 **K ≤ 1024** 다. 로드 전에 검사해 명확한 메시지로 거부한다.

**원본은 T7 에 `abs()` 를 씌운다.** `__get_diff_ts__` 가 그렇다. 수신 소켓 타임스탬프가 kprobe 진입 시각이라 블로킹 `recvmsg` 에서 음수가 나오는데, 그게 양수로 뒤집혀 T7 에 섞인다. 본 설계는 부호를 유지하고 `[27]` 로 계수한다.

### 9.3 미완

- **T2 · T6 · T7 검증** — 구현됐으나 미검증. 패킷 헤더 파싱이라는 새 코드 경로이고, 원본 대조를 포기했으므로 10절의 대조군 실험이 유일한 확증 수단이다
- **검증기 통과** — 첫 로드는 BCC rewriter 의 매크로 제약으로 컴파일 단계에서 실패했고(9.2), rev.2.1 에서 맵 getter 를 Python 생성으로 옮겨 해소했다. **clang 이후 단계(검증기)는 아직 미확인**이다
- 재전송·리오더링 상황 (`tc netem` 으로 손실 주입)
- 다중 flow / 다중 CPU — 9.2 의 경합 문제와 직결
- 관찰자 효과 정량화 — 11절

---

## 10. 검증 계획 (원본 대조 없이)

원본 `result` 테이블과 행 단위로 맞춰볼 수 없으므로, **각 pair 마다 물리적으로 반증 가능한 예측**을 세우고 그것으로 확증한다. 예측이 틀리면 훅 지점이나 매칭이 잘못된 것이다.

### 10.1 T2 — 음성 대조군

`ip_finish_output2` 는 qdisc **이전**이다 (`ip_finish_output2 → neigh_output → dev_queue_xmit → qdisc`). 따라서

- **예측 A**: `tc tbf rate` 를 100/50/25 Mbit 로 스윕해도 **T2 는 변하지 않는다.** 같은 회차에서 T1 은 1:2:4 로 변한다. T2 가 함께 변하면 훅 지점이 잘못됐거나 매칭이 엉뚱한 레코드를 짝짓고 있다.
- **예측 B**: T2 는 마이크로초대다. 밀리초대면 그 구간에 큐잉이 있다는 뜻이므로 훅 위치를 재검토해야 한다.
- **예측 C**: fanout ≈ 1. TCP skb 와 IP 패킷이 1:1 이기 때문이다. `[21] T2 P 소진` 이 발생하면 이 전제가 깨진 것이다.

### 10.2 T6 — 음성 + 양성 대조군

`ip_rcv → ip_local_deliver → ip_local_deliver_finish → tcp_v4_rcv` 는 같은 소프트IRQ 호출 체인이고 사이에 netfilter 와 라우팅만 있다.

- **예측 A (음성)**: 대역폭과 무관하다. 서브마이크로초~수 마이크로초.
- **예측 B (양성)**: `iptables` 에 규칙을 대량으로 넣으면 **T6 가 증가해야 한다.** 반응하지 않으면 두 훅 사이 구간을 실제로 재고 있지 않은 것이다. 이 대조군이 T6 검증의 핵심이다.
- **예측 C**: fanout = 1. `ip_rcv` 를 지났으나 `tcp_v4_rcv` 에 도달하지 않은 패킷(netfilter drop, 라우팅 실패)이 있으면 고아 레코드가 남아 **다음 T6 표본이 그 고아의 ts 로 부풀려진다.** fanout > 1 이 관측되면 그 표본은 버려야 한다.

### 10.3 T7 — 아티팩트 격리 실험

`[27] T7 음수 지연` 의 비율이 곧 정의 오염 비율이다.

- **빠른 수신자** (기본 `iperf3 -s`): 수신자가 대부분 `recvmsg` 에서 블로킹하므로 `[27]` 이 100% 에 가까울 것으로 예상된다. **이 조건의 T7 은 계층 간 지연이 아니라 애플리케이션 대기 시간이며, 논문에 계층 지연으로 실을 수 없다.**
- **느린 수신자** (read 사이 sleep, 또는 `rcvbuf` 를 작게 잡아 항상 백로그가 있게): `recvmsg` 가 블로킹하지 않으므로 **`[27]` == 0 이 되어야 하고, T7 이 양수의 작은 값으로 나와야 한다.** 이 조건에서만 T7 을 계층 간 지연으로 보고할 수 있다.
- 두 조건에서 **진입 기준값과 반환 기준값을 병기**해 아티팩트 크기를 정량화한다. 원본이 `abs()` 로 섞어 넣은 양이 얼마인지가 이 표에서 드러난다.

### 10.4 바이트 보존 검사 (구조적, 전 pair 공통)

7.3절의 `last_E` 출력으로 검사한다.

- **단조성**: TX 는 `m_sock_tx.last_E ≥ m_tcp_tx.last_E ≥ m_ip_tx.last_E`, RX 는 `m_ip_rx.last_E ≥ m_tcp_rx.last_E ≥ m_sock_rx.last_E`. 차이는 in-flight 바이트로 설명되어야 한다. 어긋나면 좌표계나 파싱이 틀렸다.
- **총량 일치**: `last_E − (첫 레코드의 B)` 가 `iperf3` 가 보고한 전송 바이트와 일치해야 한다 (SYN/FIN 의 ±1 이내).

### 10.5 매칭 회계 항등식

peer 링에 push 된 모든 레코드는 (a) 드레인되거나 (b) 링에 남거나 (c) overrun 으로 유실된다. 따라서 flow·pair 별로

```
Σ fanout  +  (peer.head − peer.tail)  +  peer.drop_cnt  ==  peer 계층의 push 수
```

`Σ fanout` 은 `raw` 모드의 CSV 또는 `hist` 모드의 `fanout_sum` 에서 얻는다. 이 항등식이 깨지면 drain 로직에 누락이 있다. **원본 대조를 대체하는 가장 강한 내부 검사다.**

### 10.6 불변식 카운터

`[40] E < B` 는 정의상 0 이어야 한다. `[41] head < tail` 도 9.2 의 경합이 발현하지 않으면 0 이어야 한다. 둘 중 하나라도 0 이 아니면 해당 실행의 수치는 폐기한다.

---

## 11. 관찰자 효과 측정 설계

원본은 DB 매칭이 측정 경로 밖(비동기)에서 일어났지만, 본 설계는 측정 대상 코드 경로 안에서 계산한다. 따라서 오버헤드를 분해해 보여야 논문에서 방어할 수 있다. 7절의 모드 조합으로 분해한다.

| # | 구성 | 측정되는 비용 |
|---|---|---|
| 0 | 훅 없음 (기준선) | — |
| 1 | `--mode push --no-counters` | 훅 진입 + 좌표 취득 + push |
| 2 | `--mode push` | + 진단 카운터 |
| 3 | `--mode hist --no-counters` | + drain(매칭) + 히스토그램 |
| 4 | `--mode raw --no-counters` | + perf 방출 |
| 5 | `--mode raw` | 전체 |

- (1)−(0) = 훅 비용, (3)−(1) = **매칭 비용** — 이 값이 논문의 핵심 주장(사용자 공간 DB 매칭 대비 이득)과 직접 비교되는 양이다.
- (4)−(3) = 방출 비용. 정확성 검증 전용 경로이므로 성능 수치에서 제외해야 한다.
- (2)−(1), (5)−(4) = 계측 자체의 비용.
- 지표는 `iperf3` throughput 과 `ss -tim` 의 RTT, 그리고 `perf stat` 의 cycles/packet 을 함께 본다.
- **TX 전용·RX 전용으로 나눠 수행하면 9.2 의 경합 가설도 함께 검증된다** (RX 전용에서만 `[41]` 이 오르는지).

---

## 12. 검증되지 않은 가정

논문의 threats to validity 에 그대로 들어갈 항목들이다. 전부 "이 커널 빌드에서는 맞는 것으로 보이나 보장은 없다" 부류다.

| 가정 | 근거 | 검증 방법 |
|---|---|---|
| `__tcp_transmit_skb`, `ip_finish_output2` 의 `PT_REGS_PARMn` | 둘 다 **static 함수**라 인자 전달이 ABI 가 아니라 컴파일러 결정(IPA-SRA 등)에 의존 | 9.1 의 `tc` 스윕이 T1 에 대해 간접 확증. 커널 빌드를 바꾸면 재확인 |
| `TCP_SKB_CB(skb)` 앞 8바이트 = `{seq, end_seq}` | `struct tcp_skb_cb` 정의 | `pahole` 로 오프셋 확인 |
| `__tcp_transmit_skb` 진입 시 `skb->len` = payload 길이 | 헤더 push 가 함수 내부에서 일어남 | `[35] SYN/FIN 스킵` 이 플로우당 2 내외인지 |
| `skb->tail` 이 `head` 기준 오프셋 | 64비트에서 `NET_SKBUFF_DATA_USES_OFFSET` | `[37]` 이 0 이면 이 경로를 타지 않았다는 뜻 |
| `sk_portpair >> 16` = 로컬 포트 | 리틀엔디언 | x86 전용. 빅엔디언 이식 시 수정 |
| `sock_sendmsg`/`sock_recvmsg` 가 모든 송수신을 덮는다 | `write`/`read` 도 `sock_*_iter` 를 거쳐 여기로 온다 | **`sendfile`/`splice` 는 타지 않는다.** 적용 범위가 write/send 계열 송신자로 제한됨을 논문에 명시 |
| netns 충돌 없음 | 순수 4-tuple 키 | 옵저버를 netns 하나에 한정 (원본도 사실상 이 방식) |

**엔트리 삭제**: 생성은 per-CPU ARRAY scratch 로 해결됐다 (`bpf_map_update_elem` 이 value 크기 전체를 복사하는데 BPF 스택이 512 B 뿐이므로). `ring[K]` 는 0 으로 밀 필요가 없다 — `head == tail` 이면 읽히지 않는다. 삭제는 실험 규모에서는 불필요하며, 필요해지면 `last_ts` 필드를 추가해 사용자 공간 GC 로 처리한다. LRU 맵은 활성 flow 가 조용히 축출될 수 있어 권하지 않는다.

---

## 부록 A. 기각한 설계

같은 함정을 반복하지 않기 위한 기록.

- **포인터 기반 연결 리스트** — 검증기가 맵에서 읽은 값을 스칼라로 취급해 역참조 불가. kptr 은 단일 소유자 모델이라 dual-reader 요구와 충돌. `bpf_list_head` 는 커널 6.1 이상 필요
- **대칭 병합** (양쪽 head 를 비교해 E 가 작은 쪽을 소비) — 겹치지 않는 구간을 매칭해 **틀린 값을 조용히 생산**한다. 방향 고정으로 대체
- **tail 두 개** — "양쪽 이웃이 다 내 ring 을 읽는다"는 틀린 전제. 방향 고정 후 하나로 충분
- **ISN 정규화** — 매칭 결과에 영향 없이 attach 타이밍 제약만 생성
- **통합 맵 하나** — 계층쌍별 K 차이라 모든 조합이 최댓값을 지불하게 됨
- **계층쌍별 K 분리** — `drain()` 이 제네릭이어야 하므로 깊이를 타입에 넣으면 링 타입마다 함수를 복제해야 한다. 균일 K 로 회귀 (4절)
- **팬아웃 N개 방출** — N:1 에서 N개, 1:N 에서 1개라는 비대칭 발생. 앱 데이터 단위 정의로 양쪽 1개 확정
- **재전송/리오더링 세분화 및 구제** — 설계 단계에서 버그 두 번. 검증 환경(direct Ethernet)에서 재현 불가라 검증 방법도 없음. 원본과 같이 "최댓값을 못 넘으면 버린다"로 회귀
- **원본과의 행 단위 수치 대조** — 포기. 대신 10절의 대조군 실험과 내부 항등식으로 확증한다

## 부록 B. rev.1 구현에서 고친 결함

발견 경위와 함께 남긴다. 대부분 "커널에서는 성실히 계산하는데 사용자 공간이 안 읽는다" 또는 "부호/대칭성을 놓쳤다" 부류다.

| 결함 | 증상 | 위치 |
|---|---|---|
| 지연값 u64 뺄셈 | T7 표본이 1.8e19 로 감싸 통계 파괴. 원본의 `abs()` 보다 나쁨 | 5절 (5) |
| SYN/FIN 필터 비대칭 | 플로우별 첫 T2 표본이 SYN 전송 시각부터 측정 | 6.1절 |
| 공유 `BPF_ARRAY` 카운터 | 비원자 갱신으로 값 유실 + 측정 경로에 캐시라인 경합 | 8절 |
| 훅 공유 카운터 | 파싱 실패·payload0 이 어느 훅에서 났는지 불명 | 8절 |
| per-flow 계측 미판독 | `invariant_cnt`/`drop_cnt` 를 세기만 하고 안 읽음 | 7.3절 |
| overrun 카운터 의미 혼동 | 발생 횟수를 세면서 "유실"로 표기 | 8절 `[38]`/`[39]` |
| P 소진 오보고 | 정당하게 남은 레코드까지 셈 | 5절 (4) |
| `tot_len==0` 폴백에 `skb->len` | `tcp_v4_rcv` 에서는 IP 헤더가 이미 pull 되어 값이 틀림 | 6.2절 |
| IP 단편 미검사 | 2번째 이후 단편을 TCP 헤더로 오독 가능 | 6.2절 |
| perf 유실 콜백 미등록 | 표본이 조용히 사라져 통계가 무기록 편향 | 7.2절 |
| 방출 경로를 끌 수 없음 | 관찰자 효과 실험 불가 | 7절, 11절 |
| 전역 집계 | 제어 연결이 데이터 연결 통계에 혼입 | 7.1절 |
| 사용자 공간 리스트 무한 증가 | 장시간 실행 시 메모리 선형 증가 | 7.2절 |
| P 를 네 호출부 모두 128 전개 | 프로그램 불필요하게 큼 | 4절 |
| 시그널 핸들러에서 요약 출력 | SIGINT 두 번이면 닫힌 파일에 flush | — |
| `#pragma unroll` 없는 `while` 의 죽은 `except` | SIGINT 핸들러 설치 후 도달 불가 | — |