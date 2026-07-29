#!/usr/bin/env python3
"""
latscope_ebpf.py — LatScope 계층 간 지연을 커널 eBPF 맵에서 계산 (rev.2)

측정 구간 (논문 표기):
    T1  TX  Socket -> TCP      sock_sendmsg      -> __tcp_transmit_skb
    T2  TX  TCP    -> IP       __tcp_transmit_skb-> ip_finish_output2
    T6  RX  IP     -> TCP      ip_rcv            -> tcp_v4_rcv
    T7  RX  TCP    -> Socket   tcp_v4_rcv        -> sock_recvmsg

좌표계는 raw TCP sequence number 로 통일한다. ISN 정규화도, 계층별 누적
카운터도 쓰지 않는다. 소켓 계층은 tp->write_seq / tp->copied_seq 에서,
패킷 계층은 헤더의 seq + payload_len 에서 E 를 얻는다.

매칭은 방향 고정 규칙을 따른다 — 인과적으로 나중에 처리되는 계층이 먼저
처리된 계층의 링을 자기 E 로 드레인하고, 팬아웃이 있어도 가장 오래된
레코드 하나로만 지연값을 낸다 (측정 단위 = 앱 데이터 단위).

──────────────────────────── rev.2 에서 고친 것 ────────────────────────────

1. 지연값을 s64 로 계산한다. T7 의 self_ts 는 sock_recvmsg *진입* 시각이라
   블로킹 recv 에서 데이터 도착보다 앞선다. rev.1 은 u64 뺄셈이라 이때
   1.8e19 로 감싸서 T7 통계 전체를 파괴했다. 부호를 그대로 실어 보내고
   음수 표본을 pair 별로 따로 센다 ([24]~[27]).
2. SYN/FIN 을 TCP TX 에서 배제한다. rev.1 은 end_seq != seq 만 봤으므로
   시퀀스 1 을 소비하는 SYN/FIN 이 m_tcp_tx 에 들어갔고, IP 계층은
   payload==0 으로 버리므로 고아 레코드가 남아 **플로우별 첫 T2 표본이
   SYN 전송 시각부터** 측정되었다.
3. 진단 카운터를 BPF_PERCPU_ARRAY + lock_xadd 로 바꿨다. rev.1 은 공유
   BPF_ARRAY 를 패킷마다 비원자 갱신해 (a) 값이 유실되고 (b) 측정 경로에서
   CPU 간 캐시라인 경합을 만들었다 — 관찰자 효과를 정량화하려는 도구가
   스스로 만든 오버헤드다. 성능 측정용으로 --no-counters 도 추가.
4. 훅별 카운터 분리. rev.1 은 파싱 실패/payload0 을 3~4 개 훅이 공유해
   어디서 발생했는지 알 수 없었다.
5. 플로우별 drop_cnt / discard_cnt / invariant_cnt 를 종료 시 실제로 읽어
   출력한다. rev.1 은 커널에서 세기만 하고 사용자 공간이 읽지 않았다.
6. overrun 카운터를 발생 횟수([38])와 유실 레코드 수([39])로 분리했다.
   rev.1 은 발생 횟수를 세면서 "유실"이라고 표기했다.
7. P 소진 판정을 정정했다. rev.1 은 한도 소진 후 tail != head 이면 셌는데,
   남은 레코드가 self_E 를 넘어 정당하게 남은 경우까지 포함됐다. 이제
   다음 레코드가 실제로 매칭 가능할 때만 센다.
8. P 를 계층별로 분리했다 (소켓 인접 128, 중간 계층 16). 설계 문서대로.
9. IP 단편 배제. rev.1 의 parse_skb 는 frag_off 를 보지 않아 2번째 이후
   단편의 payload 를 TCP 헤더로 오독할 수 있었다 ([36]).
10. tot_len==0 폴백을 skb->len 에서 skb->tail - skb->network_header 로
    바꿨다. tcp_v4_rcv 진입 시점에는 IP 헤더가 이미 pull 되어 있어
    skb->len 이 IP total length 가 아니다 (rev.1 의 잠재 버그).
    폴백 사용 여부도 센다 ([37]).
11. perf 이벤트 손실 콜백 등록. rev.1 은 표본이 유실되어도 통계에 아무
    흔적이 남지 않았다.
12. 플로우별 집계. rev.1 은 4-tuple 을 버리고 전역으로 섞었다 (iperf3 의
    제어 연결이 같은 포트를 쓰므로 저속 연결이 통계에 혼입된다).
13. --mode {raw,hist,push} 추가.
      raw  : perf 로 원시값 방출 (정확성 검증용)
      hist : 커널 내 플로우별 히스토그램, 원시값 방출 없음 (성능 측정용)
      push : drain 없이 push 만 (훅 비용과 매칭 비용의 분리 측정용)
    rev.1 은 방출 경로를 끌 수 없어 관찰자 효과 실험이 불가능했다.
14. 백분위 표본을 예비수조(reservoir)로 제한해 장시간 실행 시 사용자 공간
    메모리가 무한히 늘지 않게 했다.
15. head < tail 이라는 불가능한 상태를 감지해 센다 ([41]) — 아래 (a) 참조.
16. --duration 추가. 시그널 핸들러에서 요약을 출력하지 않고 플래그만 세운다
    (rev.1 은 SIGINT 를 두 번 받으면 닫힌 파일에 flush 를 시도했다).

rev.2.1 (실기기 첫 로드에서 발견):
17. 맵 getter 를 C 매크로에서 Python 문자열 생성으로 이전. BCC rewriter 는
    매크로 전개 위치의 맵 함수 호출(NAME.lookup 등)을 재작성하지 못한다
    ("cannot use map function inside a macro").
18. drain 의 #pragma unroll 제거. 커널 5.3+ 검증기는 bounded loop 를 직접
    시뮬레이션하므로 전개는 프로그램 크기만 키운다.
19. --ring-depth 상한 검사. ring_scratch 가 BPF_PERCPU_ARRAY 라 value 가
    per-CPU 할당 한계(32 KB)를 넘으면 로드가 실패한다 → K <= 1024.

──────────────────────── 고치지 않은 / 고칠 수 없는 것 ────────────────────────

(a) RX 경로의 경합. m_tcp_rx 는 소프트IRQ(tcp_v4_rcv)가 push 하고 프로세스
    컨텍스트(sock_recvmsg kretprobe)가 drain 한다. 단일 플로우·단일 CPU
    여도 소프트IRQ 가 프로세스 컨텍스트의 tail 갱신을 선점할 수 있으므로
    경합은 상시 존재한다. kprobe 는 bpf_spin_lock 을 쓸 수 없어(검증기의
    is_tracing_prog_type) 이 구조로는 해결 불가다. fentry/fexit 이전 또는
    lock-free SPSC 재설계가 필요하다. 여기서는 [41] 로 **징후만 감지**한다.
    T7 수치는 이 문제가 해결될 때까지 잠정값으로 취급해야 한다.
(b) __tcp_transmit_skb / ip_finish_output2 는 static 함수다. PT_REGS_PARMn
    이 맞는다는 보장은 ABI 가 아니라 이 빌드의 컴파일러 결정(IPA-SRA 등)에
    의존한다. 커널을 바꿀 때마다 재확인해야 한다.
(c) sendfile / splice 송신은 sock_sendmsg 를 타지 않으므로 T1 이 나오지
    않는다. write/send 계열 송신자에만 적용된다.
(d) sk_portpair >> 16 은 리틀엔디언 전제다.
(e) TFO(SYN+data)는 시퀀스가 1 어긋난다. 본 실험 환경에서는 발생하지 않는다.
(f) T1 은 계층 처리 지연이 아니라 sndbuf 백프레셔 큐잉 지연이다 (ts 가
    sendmsg 진입 시각이므로 블로킹 시간이 전부 포함된다). T2 (마이크로초대
    스택 처리 지연)와 이질적인 양이므로 합산하거나 같은 축에 놓으면 안 된다.

사용법:
    sudo python3 latscope_ebpf.py 5001 --csv out.csv          # 정확성 검증
    sudo python3 latscope_ebpf.py 5001 --mode hist -d 30      # 커널 내 집계
    sudo python3 latscope_ebpf.py 5001 --mode push --no-counters -d 30
                                                              # 훅만 (기준선)
"""

import sys
import time
import random
import signal
import argparse
from bcc import BPF

# ─────────────────────────── CLI ───────────────────────────

ap = argparse.ArgumentParser()
ap.add_argument("port", nargs="?", type=int, default=0, help="포트 필터")
ap.add_argument("--csv", metavar="PATH", default=None, help="원시값 CSV (raw 모드)")
ap.add_argument("--quiet", action="store_true", help="실시간 출력 끔")
ap.add_argument("--mode", choices=("raw", "hist", "push"), default="raw",
                help="raw=원시값 방출, hist=커널 내 집계, push=drain 없음")
ap.add_argument("-d", "--duration", type=float, default=0,
                help="측정 시간(초). 0 이면 Ctrl-C 까지")
# K 산정: 링에 동시에 존재할 수 있는 레코드 수 = (in-flight 바이트) /
# (레코드당 바이트 granularity). 소켓 인접 링은 write 단위(수십 KB~)라
# 512 도 과분하지만, TCP/IP 링은 skb 단위(MTU~64KB)라 고BDP 에서 부족해질
# 수 있다. 균일하게 최댓값을 잡고 [38]/[39] 로 감시한다.
ap.add_argument("--ring-depth", type=int, default=1024,
                help="링 깊이 K (2의 거듭제곱, 기본 1024)")
ap.add_argument("--p-sock", type=int, default=128,
                help="소켓 인접 드레인 상한 (T1, T7)")
ap.add_argument("--p-mid", type=int, default=16,
                help="중간 계층 드레인 상한 (T2, T6)")
ap.add_argument("--max-flows", type=int, default=64,
                help="맵당 최대 flow 수 (해시 맵은 선할당된다)")
ap.add_argument("--max-samples", type=int, default=500_000,
                help="pair 별 백분위 표본 상한 (초과 시 예비수조 표집)")
# 표본 상한별 p50 상대오차(지수분포 모의): 4096 -> 최대 4.6%,
# 16384 -> 2.5%, 65536 -> 1.0%. n/평균/최소/최대/음수 개수는 상한과
# 무관하게 정확하다. 플로우가 많으면 메모리와 교환해야 한다.
ap.add_argument("--flow-samples", type=int, default=16_384,
                help="플로우별 백분위 표본 상한 (기본 16384, p50 오차 <2.5%%)")
ap.add_argument("--no-counters", action="store_true",
                help="진단 카운터를 컴파일 타임에 제거 (성능 측정용)")
args = ap.parse_args()

K = args.ring_depth
if K & (K - 1):
    sys.exit("--ring-depth 는 2의 거듭제곱이어야 합니다")
_RING_VALUE_BYTES = 40 + 16 * K          # 고정 필드 40 B + struct rec 16 B x K
if _RING_VALUE_BYTES > 32768:
    sys.exit(f"--ring-depth {K}: struct ring_value = {_RING_VALUE_BYTES} B 가 "
             "per-CPU 맵 value 한계(PCPU_MIN_UNIT_SIZE = 32 KB)를 넘습니다. "
             "ring_scratch 가 BPF_PERCPU_ARRAY 이므로 K <= 1024 로 두십시오")
P_MAX = max(args.p_sock, args.p_mid)
MODE_NUM = {"raw": 0, "hist": 1, "push": 2}[args.mode]
if args.csv and args.mode != "raw":
    sys.exit("--csv 는 raw 모드에서만 유효합니다")

# ─────────────────────────── 심볼 해석 ───────────────────────────


def load_kallsyms():
    syms = set()
    try:
        with open("/proc/kallsyms") as f:
            for line in f:
                p = line.split()
                if len(p) >= 3:
                    syms.add(p[2])
    except Exception as e:
        sys.exit(f"/proc/kallsyms 를 읽을 수 없습니다: {e}")
    return syms


SYMS = load_kallsyms()


def pick(*names):
    for n in names:
        if n in SYMS:
            return n
    sys.exit("심볼을 찾을 수 없습니다: " + " / ".join(names))


TCP_TX_FN = pick("__tcp_transmit_skb", "tcp_transmit_skb")
IP_TX_FN = pick("ip_finish_output2")
IP_RX_FN = pick("ip_rcv")
TCP_RX_FN = pick("tcp_v4_rcv")


# ─────────────────────────── 카운터 인덱스 ───────────────────────────
# C 쪽 #define 과 순서가 반드시 일치해야 한다. 하단에서 자동 검증한다.

C_INDEX = [
    "sock_tx push", "sock_tx discard",
    "tcp_tx  push", "tcp_tx  discard",
    "ip_tx   push", "ip_tx   discard",
    "ip_rx   push", "ip_rx   discard",
    "tcp_rx  push", "tcp_rx  discard",
    "sock_rx push", "sock_rx discard",
    "T1 match", "T2 match", "T6 match", "T7 match",
    "T1 peer 링 없음", "T2 peer 링 없음", "T6 peer 링 없음", "T7 peer 링 없음",
    "T1 P 소진", "T2 P 소진", "T6 P 소진", "T7 P 소진",
    "T1 음수 지연", "T2 음수 지연", "T6 음수 지연", "T7 음수 지연",
    "파싱 실패 ip_tx", "파싱 실패 ip_rx", "파싱 실패 tcp_rx",
    "payload0 tcp_tx", "payload0 ip_tx", "payload0 ip_rx", "payload0 tcp_rx",
    "SYN/FIN 스킵", "IP 단편 스킵", "tot_len 폴백",
    "overrun 발생", "overrun 유실 레코드",
    "불변식 위반 E<B", "head<tail (경합 징후)",
    "엔트리 생성 실패", "scratch 실패", "hist 갱신 실패",
]
# 주의를 끌어야 하는 인덱스 (0 이 아니면 결과를 의심해야 함)
ALARM = {28, 29, 30, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44}

bpf_text = r"""
#include <linux/net.h>
#include <linux/tcp.h>
#include <linux/skbuff.h>
#include <linux/in.h>
#include <net/sock.h>

#define K            __K__
#define P_SOCK       __P_SOCK__
#define P_MID        __P_MID__
#define P_MAX        __P_MAX__
#define MAX_FLOWS    __MAX_FLOWS__
#define FILTER_PORT  __PORT__
#define WITH_CNT     __WITH_CNT__

#define MODE_RAW  0
#define MODE_HIST 1
#define MODE_PUSH 2
#define MODE      __MODE__

#ifndef lock_xadd
#define lock_xadd(ptr, val) ((void)__sync_fetch_and_add(ptr, val))
#endif
#define AI inline __attribute__((always_inline))

/* 계층쌍 식별자와 pair 인덱스 (카운터 오프셋용) */
#define PAIR_T1 1
#define PAIR_T2 2
#define PAIR_T6 6
#define PAIR_T7 7
#define PI_T1 0
#define PI_T2 1
#define PI_T6 2
#define PI_T7 3

/* ── 진단 카운터 인덱스. Python C_INDEX 와 순서가 같아야 한다 ── */
#define C_SOCK_TX_PUSH    0
#define C_SOCK_TX_DISC    1
#define C_TCP_TX_PUSH     2
#define C_TCP_TX_DISC     3
#define C_IP_TX_PUSH      4
#define C_IP_TX_DISC      5
#define C_IP_RX_PUSH      6
#define C_IP_RX_DISC      7
#define C_TCP_RX_PUSH     8
#define C_TCP_RX_DISC     9
#define C_SOCK_RX_PUSH   10
#define C_SOCK_RX_DISC   11
#define C_MATCH_BASE     12        /* + pi */
#define C_NORING_BASE    16        /* + pi */
#define C_PEXH_BASE      20        /* + pi */
#define C_NEG_BASE       24        /* + pi */
#define C_PF_IP_TX       28
#define C_PF_IP_RX       29
#define C_PF_TCP_RX      30
#define C_P0_TCP_TX      31
#define C_P0_IP_TX       32
#define C_P0_IP_RX       33
#define C_P0_TCP_RX      34
#define C_CTRL_SKIP      35
#define C_FRAG_SKIP      36
#define C_TOTLEN_FB      37
#define C_OVERRUN        38
#define C_OVERRUN_RECS   39
#define C_INVARIANT      40
#define C_TORN           41
#define C_CREATE_FAIL    42
#define C_SCRATCH_FAIL   43
#define C_HIST_FAIL      44
#define C_NCNT           45

/* ─────────────────────────── 자료구조 ─────────────────────────── */

/* 방향에 무관하게 (로컬, 원격) 으로 저장한다.
   그래야 소켓에서 뽑은 키와 패킷에서 뽑은 키가 같아진다.  */
struct flow_key {
    __be32 laddr, raddr;
    u16    lport, rport;        /* 호스트 오더 */
};

struct rec {
    u32 B;                      /* 직전 레코드의 E — 불변식 검증용 */
    u32 E;                      /* raw TCP sequence number */
    u64 ts;
};

struct ring_value {
    u32 head, tail;
    u32 last_E;
    u8  seq_init;
    u8  _pad[3];
    u64 drop_cnt, discard_cnt, invariant_cnt;
    struct rec ring[K];
};

/* 링이 필요 없는 종점(TX 의 IP, RX 의 Socket)용 */
struct state_value {
    u32 last_E;
    u8  seq_init;
    u8  _pad[3];
    u64 discard_cnt;
};

/* kprobe -> kretprobe 인계 */
struct stash_t {
    u64 sk;
    u64 ts;
    struct flow_key key;
};

/* 8바이트 정렬 순으로 배치. rev.1 의 _pad 는 실제 패딩보다 작았다. */
struct out_t {
    u64 peer_ts;
    u64 self_ts;
    u64 self_ts_ret;            /* 소켓 훅일 때만: kretprobe 시각 */
    s64 lat;                    /* 부호 있음 — T7 은 음수가 정상적으로 나온다 */
    u32 laddr, raddr;
    u32 peer_E, self_E;
    u32 fanout;
    u16 lport, rport;
    u8  pair;
    u8  _pad[3];
};

/* ─────────────────────────── 맵 ─────────────────────────── */

#if MODE == MODE_RAW
BPF_PERF_OUTPUT(events);
#endif

/* per-CPU. 공유 배열이면 패킷마다 CPU 간 캐시라인이 튄다. */
BPF_PERCPU_ARRAY(cnt, u64, 64);
BPF_PERCPU_ARRAY(ring_scratch,  struct ring_value,  1);
BPF_PERCPU_ARRAY(state_scratch, struct state_value, 1);
BPF_HASH(stash_tx, u32, struct stash_t, 10240);
BPF_HASH(stash_rx, u32, struct stash_t, 10240);

#if WITH_CNT
static AI void bump_n(u32 idx, u64 n)
{
    u32 k = idx;
    u64 *v = cnt.lookup(&k);
    if (v) lock_xadd(v, n);      /* per-CPU 슬롯이므로 같은 CPU 의
                                    소프트IRQ 선점만 막으면 된다 */
}
static AI void bump(u32 idx) { bump_n(idx, 1); }
#else
static AI void bump_n(u32 idx, u64 n) { (void)idx; (void)n; }
static AI void bump(u32 idx) { (void)idx; }
#endif

static AI void ring_init(struct ring_value *v)
{
    /* ring[K] 는 밀지 않는다 — head == tail 이면 읽히지 않는다 */
    v->head = 0;  v->tail = 0;
    v->last_E = 0; v->seq_init = 0;
    v->drop_cnt = 0; v->discard_cnt = 0; v->invariant_cnt = 0;
}

static AI void state_init(struct state_value *v)
{
    v->last_E = 0; v->seq_init = 0; v->discard_cnt = 0;
}

/* 계층별 맵과 getter 는 Python 이 문자열로 생성해 여기 삽입한다.
   C 매크로로 만들면 BCC rewriter 가 매크로 전개 위치의 맵 함수 호출을
   재작성하지 못한다 ("cannot use map function inside a macro" —
   실기기 첫 로드에서 확인). */
__MAP_GETTERS__

/* ───────────────────── 커널 내 히스토그램 (hist 모드) ───────────────────── */

#if MODE == MODE_HIST
/* log2 + 하위 2비트 = 옥타브당 4칸 (약 19% 해상도).
   슬롯 = floor(log2 v) * 4 + ((v >> (l-2)) & 3). 160칸이면 약 10초까지. */
#define NBUCKET 160

struct hist_key {
    struct flow_key flow;
    u8  pair;
    u8  _pad[3];
};

struct hist_val {
    u64 n, neg;
    u64 sum, min, max;
    u64 fanout_sum, fanout_max;
    u64 b[NBUCKET];
};

BPF_HASH(hist, struct hist_key, struct hist_val, __MAX_HIST__);
BPF_PERCPU_ARRAY(hist_scratch, struct hist_val, 1);

/* __builtin_clzll 은 BPF 타깃에서 libcall 로 떨어질 수 있어 직접 센다. */
static AI u32 log2_64(u64 v)
{
    u32 r = 0;
    #pragma unroll
    for (int i = 5; i >= 0; i--) {
        u32 s = 1u << i;
        if (v >> s) { v >>= s; r += s; }
    }
    return r;
}

static AI u32 hist_slot(u64 v)
{
    if (v == 0) return 0;
    u32 l = log2_64(v);
    u32 slot;
    if (l < 2) {
        slot = l;
    } else {
        u32 sub = (u32)((v >> ((l - 2) & 63)) & 3);
        slot = l * 4 + sub;
    }
    if (slot >= NBUCKET) slot = NBUCKET - 1;
    return slot;
}

static AI void hist_add(struct flow_key *k, u8 pair, s64 lat, u32 fanout)
{
    struct hist_key hk = {};
    hk.flow = *k;
    hk.pair = pair;

    struct hist_val *h = hist.lookup(&hk);
    if (!h) {
        u32 z = 0;
        struct hist_val *ini = hist_scratch.lookup(&z);
        if (!ini) { bump(C_SCRATCH_FAIL); return; }
        __builtin_memset(ini, 0, sizeof(*ini));
        ini->min = ~0ULL;
        hist.insert(&hk, ini);
        h = hist.lookup(&hk);
        if (!h) { bump(C_HIST_FAIL); return; }
    }

    h->n++;
    h->fanout_sum += fanout;
    if (fanout > h->fanout_max) h->fanout_max = fanout;

    if (lat < 0) { h->neg++; return; }

    u64 v = (u64)lat;
    h->sum += v;
    if (v < h->min) h->min = v;
    if (v > h->max) h->max = v;
    u32 s = hist_slot(v);
    if (s < NBUCKET) h->b[s]++;
}
#endif  /* MODE_HIST */

/* ─────────────────────────── 공통 헬퍼 ─────────────────────────── */

static AI int port_ok(struct flow_key *k)
{
#if FILTER_PORT != 0
    if (k->lport != FILTER_PORT && k->rport != FILTER_PORT) return 0;
#endif
    return 1;
}

/* 소켓에서 키를 뽑는다. 방향과 무관하게 (로컬, 원격).
   sk_num 은 익명 union 안이라 BCC 리라이터가 오프셋을 틀릴 수 있어
   sk_portpair 상위 16비트를 쓴다 (원본 LatScope 와 동일한 우회로).
   리틀엔디언 전제. */
static AI void key_from_sk(struct sock *sk, struct flow_key *k)
{
    k->laddr = sk->sk_rcv_saddr;
    k->raddr = sk->sk_daddr;
    k->lport = (u16)(sk->sk_portpair >> 16);
    k->rport = bpf_ntohs(sk->sk_dport);
}

static AI struct sock *tcp_sk_from_socket(struct socket *sock)
{
    if (!sock) return NULL;
    short type = sock->type;
    if (type != SOCK_STREAM) return NULL;
    struct sock *sk = sock->sk;
    if (!sk) return NULL;
    u16 family = sk->sk_family;
    if (family != AF_INET) return NULL;
    return sk;
}

struct hdrs {
    __be32 saddr, daddr;
    u16 sport, dport;           /* 호스트 오더 */
    u32 seq;
    u32 payload;
    u8  ok;
    u8  frag;                   /* 단편이라 배제됨 */
    u8  fallback;               /* tot_len==0 폴백 사용 */
};

/* skb 에서 IPv4/TCP 헤더를 파싱한다.
   네트워크 헤더 위치는 세 훅 모두 skb->head + skb->network_header 로 유효하다.
   전송 헤더는 훅마다 설정 시점이 달라 신뢰할 수 없으므로
   network_header + ihl 로 직접 계산한다. */
static AI void parse_skb(struct sk_buff *skb, struct hdrs *h)
{
    h->ok = 0; h->frag = 0; h->fallback = 0;
    if (!skb) return;

    u32 nh_off = skb->network_header;
    u32 tail   = skb->tail;         /* 64비트: sk_buff_data_t 는 head 기준 오프셋 */
    u64 nh = (u64)skb->head + (u64)nh_off;

    u8 ip[20];
    if (bpf_probe_read_kernel(&ip, sizeof(ip), (void *)nh) < 0) return;
    if ((ip[0] >> 4) != 4)          return;     /* IPv4 아님 */
    if (ip[9] != IPPROTO_TCP)       return;     /* TCP 아님 */

    /* 단편은 배제한다. 2번째 이후 단편에는 TCP 헤더가 없어 doff 검사를
       우연히 통과하면 쓰레기 레코드가 들어가고, 첫 단편도 payload 회계가
       TCP 계층과 어긋난다. TCP 에서는 MSS 클램프 때문에 거의 없어야 한다. */
    u32 frag_off = (((u32)ip[6] & 0x1f) << 8) | (u32)ip[7];
    if (frag_off != 0 || (ip[6] & 0x20)) { h->frag = 1; return; }

    u32 ihl = (ip[0] & 0x0f) * 4;
    if (ihl < 20 || ihl > 60)       return;

    u32 tot = ((u32)ip[2] << 8) | (u32)ip[3];
    if (tot == 0) {
        /* GSO 로 tot_len 이 0 인 경우. skb->len 을 쓰면 안 된다 —
           tcp_v4_rcv 진입 시점에는 IP 헤더가 이미 pull 되어 있어
           skb->len 이 IP total length 가 아니다. tail - network_header
           는 세 훅에서 모두 옳다. */
        if (tail <= nh_off)         return;
        tot = tail - nh_off;
        h->fallback = 1;
    }

    u8 tcp[20];
    if (bpf_probe_read_kernel(&tcp, sizeof(tcp), (void *)(nh + ihl)) < 0) return;

    u32 doff = (tcp[12] >> 4) * 4;
    if (doff < 20 || doff > 60)     return;
    if (tot < ihl + doff)           return;

    h->sport   = ((u16)tcp[0] << 8) | (u16)tcp[1];
    h->dport   = ((u16)tcp[2] << 8) | (u16)tcp[3];
    h->seq     = ((u32)tcp[4] << 24) | ((u32)tcp[5] << 16)
               | ((u32)tcp[6] << 8)  | (u32)tcp[7];
    h->payload = tot - ihl - doff;
    __builtin_memcpy(&h->saddr, &ip[12], 4);
    __builtin_memcpy(&h->daddr, &ip[16], 4);
    h->ok = 1;
}

/* ─────────────────────── push / drain ─────────────────────── */

/* 반환 0 이면 drain 을 건너뛴다 (재전송 시 오매칭 방지) */
static AI int ring_push(struct ring_value *v, u32 E, u64 ts, u32 disc_idx)
{
    u32 B;
    if (!v->seq_init) {
        v->seq_init = 1;
        B = E;                                  /* 첫 레코드는 하한을 모름 */
    } else if ((s32)(E - v->last_E) <= 0) {
        v->discard_cnt++;
        bump(disc_idx);
        return 0;
    } else {
        B = v->last_E;
    }

    u32 idx = v->head & (K - 1);
    if (idx < K) {                              /* 검증기 힌트 */
        v->ring[idx].B  = B;
        v->ring[idx].E  = E;
        v->ring[idx].ts = ts;
    }
    v->last_E = E;
    v->head++;
    return 1;
}

static AI int state_push(struct state_value *v, u32 E, u32 disc_idx)
{
    if (!v->seq_init) {
        v->seq_init = 1;
    } else if ((s32)(E - v->last_E) <= 0) {
        v->discard_cnt++;
        bump(disc_idx);
        return 0;
    }
    v->last_E = E;
    return 1;
}

#if MODE != MODE_PUSH
/* peer 링을 자기 E 로 드레인한다. 매칭은 가장 오래된 레코드 하나뿐.
   p_max 는 호출부에서 상수로 넘어오므로 인라인 후 상수 접힘된다. */
static AI void drain(struct pt_regs *ctx, struct ring_value *peer,
                     struct flow_key *k, u8 pair, u32 pi,
                     u32 self_E, u64 self_ts, u64 self_ts_ret,
                     u32 p_max)
{
    /* head < tail 은 어떤 정상 경로로도 만들어지지 않는다. m_tcp_rx 는
       소프트IRQ 가 push, 프로세스 컨텍스트가 drain 하므로 찢어진 상태가
       실제로 관측될 수 있다. 감지되면 이 이벤트를 버린다. */
    if ((s32)(peer->head - peer->tail) < 0) { bump(C_TORN); return; }

    if (peer->head - peer->tail > K) {           /* overrun */
        u32 lost = peer->head - peer->tail - K;
        peer->drop_cnt += lost;
        bump(C_OVERRUN);
        bump_n(C_OVERRUN_RECS, lost);
        peer->tail = peer->head - K;
    }

    u64 matched_ts = 0;
    u32 matched_E  = 0;
    int found  = 0;
    u32 fanout = 0;
    u32 used   = 0;

    /* 루프는 전개하지 않는다. 커널 5.3+ 검증기가 bounded loop 를 직접
       시뮬레이션하며, i < P_MAX(컴파일 타임 상수)가 상한을 보장한다.
       전개하면 2x128 + 2x16 반복이 네 호출 지점에 펼쳐져 프로그램만 커진다. */
    for (u32 i = 0; i < p_max; i++) {
        if (i >= P_MAX) break;                   /* 검증기용 상한 */
        if (peer->tail == peer->head) break;

        u32 idx = peer->tail & (K - 1);
        if (idx >= K) break;
        struct rec *r = &peer->ring[idx];

        if ((s32)(self_E - r->E) < 0) break;     /* 아직 못 넘음 */

        if ((s32)(self_E - r->B) < 0) {          /* 불변식 — 절대 안 걸려야 함 */
            peer->invariant_cnt++;
            bump(C_INVARIANT);
        }

        if (!found) {                             /* 가장 오래된 것 하나만 */
            matched_ts = r->ts;
            matched_E  = r->E;
            found = 1;
        }
        peer->tail++;
        fanout++;
        used++;
    }

    /* P 소진의 정확한 정의: 한도를 다 쓴 뒤에도 "지금 매칭 가능한" 레코드가
       남아 있는 경우만. tail != head 만 보면 self_E 를 넘어 정당하게 남은
       레코드까지 세게 된다 (rev.1 의 오보고). */
    if (used == p_max && peer->tail != peer->head) {
        u32 idx = peer->tail & (K - 1);
        if (idx < K && (s32)(self_E - peer->ring[idx].E) >= 0)
            bump(C_PEXH_BASE + pi);
    }

    if (!found) return;

    /* 부호 있는 뺄셈. T7 의 self_ts 는 recvmsg *진입* 시각이므로 블로킹
       수신에서 음수가 나오는 것이 정상이다. u64 로 감싸면 통계가 파괴된다. */
    s64 lat = (s64)(self_ts - matched_ts);
    if (lat < 0) bump(C_NEG_BASE + pi);

    bump(C_MATCH_BASE + pi);

#if MODE == MODE_HIST
    (void)ctx; (void)matched_E; (void)self_ts_ret;
    hist_add(k, pair, lat, fanout);
#else
    struct out_t o = {};
    o.laddr = k->laddr;  o.raddr = k->raddr;
    o.lport = k->lport;  o.rport = k->rport;
    o.pair  = pair;
    o.peer_E = matched_E;  o.self_E = self_E;
    o.peer_ts = matched_ts;
    o.self_ts = self_ts;
    o.self_ts_ret = self_ts_ret;
    o.lat = lat;
    o.fanout = fanout;
    events.perf_submit(ctx, &o, sizeof(o));
#endif
}
#endif  /* MODE != MODE_PUSH */

/* ═══════════════════════════ TX 경로 ═══════════════════════════ */

/* ── Socket TX : push (T1 의 시작점) ── */

int k_sendmsg(struct pt_regs *ctx)
{
    struct socket *sock = (struct socket *)PT_REGS_PARM1(ctx);
    struct sock *sk = tcp_sk_from_socket(sock);
    if (!sk) return 0;

    struct stash_t s = {};
    key_from_sk(sk, &s.key);
    if (!port_ok(&s.key)) return 0;

    s.sk = (u64)sk;
    s.ts = bpf_ktime_get_boot_ns();             /* 진입 시각 = T1 의 시작 */

    u32 tid = bpf_get_current_pid_tgid();       /* 하위 32비트 = TID */
    stash_tx.update(&tid, &s);
    return 0;
}

int kr_sendmsg(struct pt_regs *ctx)
{
    u32 tid = bpf_get_current_pid_tgid();
    struct stash_t *s = stash_tx.lookup(&tid);
    if (!s) return 0;

    int ret = PT_REGS_RC(ctx);
    if (ret <= 0) { stash_tx.delete(&tid); return 0; }

    /* 맵에서 꺼낸 포인터는 검증기가 스칼라로 보므로 명시적 probe read */
    u32 E = 0;
    bpf_probe_read_kernel(&E, sizeof(E),
        (void *)(s->sk + offsetof(struct tcp_sock, write_seq)));

    struct ring_value *v = m_sock_tx_get(&s->key);
    if (v && ring_push(v, E, s->ts, C_SOCK_TX_DISC))
        bump(C_SOCK_TX_PUSH);

    stash_tx.delete(&tid);
    return 0;
}

/* ── TCP TX : push + drain(m_sock_tx) -> T1 ── */

int k_tcp_tx(struct pt_regs *ctx)
{
    struct sock    *sk  = (struct sock *)PT_REGS_PARM1(ctx);
    struct sk_buff *skb = (struct sk_buff *)PT_REGS_PARM2(ctx);
    if (!sk || !skb) return 0;

    u16 family = sk->sk_family;
    if (family != AF_INET) return 0;

    struct flow_key key = {};
    key_from_sk(sk, &key);
    if (!port_ok(&key)) return 0;

    /* TCP_SKB_CB(skb) 앞 8바이트 = { u32 seq; u32 end_seq; }
       이 시점에는 TCP 헤더가 아직 만들어지지 않았다.               */
    u32 seqs[2] = {};
    bpf_probe_read_kernel(&seqs, sizeof(seqs),
        ((char *)skb) + offsetof(struct sk_buff, cb));
    u32 seq = seqs[0], E = seqs[1];

    if (E == seq) { bump(C_P0_TCP_TX); return 0; }   /* 순수 ACK */

    /* SYN/FIN 은 payload 없이 시퀀스 1 을 소비한다. IP 계층은 payload==0
       으로 이들을 버리므로 여기서도 버려야 대칭이 맞는다. 그대로 두면
       고아 레코드가 남아 플로우별 첫 T2 표본이 SYN 전송 시각부터 측정된다.
       __tcp_transmit_skb 진입 시점에는 TCP 헤더가 아직 push 되지 않았으므로
       skb->len 이 payload 길이다. 조건을 (len==0 && E-seq==1) 로 좁혀서,
       혹시 이 가정이 틀려도 실데이터를 버리지 않게 한다.
       데이터에 FIN 이 피기백된 마지막 세그먼트는 E 가 IP 계층보다 1 크므로
       그 레코드 하나만 T2 매칭이 안 된다 (플로우당 1 표본, 무시 가능). */
    u32 slen = skb->len;
    if (slen == 0 && (E - seq) == 1) { bump(C_CTRL_SKIP); return 0; }

    u64 ts = bpf_ktime_get_boot_ns();

    /* 자기 링에 push (T2 용, IP 가 읽는다) */
    struct ring_value *self = m_tcp_tx_get(&key);
    if (!self) return 0;
    if (!ring_push(self, E, ts, C_TCP_TX_DISC)) return 0;    /* 재전송 → drain 생략 */
    bump(C_TCP_TX_PUSH);

#if MODE != MODE_PUSH
    /* 소켓 링 드레인 → T1 */
    struct ring_value *peer = m_sock_tx.lookup(&key);
    if (!peer) { bump(C_NORING_BASE + PI_T1); return 0; }
    drain(ctx, peer, &key, PAIR_T1, PI_T1, E, ts, 0, P_SOCK);
#endif
    return 0;
}

/* ── IP TX : push(state) + drain(m_tcp_tx) -> T2 ── */

int k_ip_tx(struct pt_regs *ctx)
{
    struct sk_buff *skb = (struct sk_buff *)PT_REGS_PARM3(ctx);

    struct hdrs h = {};
    parse_skb(skb, &h);
    if (!h.ok) {
        bump(h.frag ? C_FRAG_SKIP : C_PF_IP_TX);
        return 0;
    }
    if (h.fallback) bump(C_TOTLEN_FB);
    if (!h.payload) { bump(C_P0_IP_TX); return 0; }

    struct flow_key key = {};                    /* TX: src = 로컬 */
    key.laddr = h.saddr; key.raddr = h.daddr;
    key.lport = h.sport; key.rport = h.dport;
    if (!port_ok(&key)) return 0;

    u32 E  = h.seq + h.payload;
    u64 ts = bpf_ktime_get_boot_ns();

    struct state_value *self = m_ip_tx_get(&key);
    if (!self) return 0;
    if (!state_push(self, E, C_IP_TX_DISC)) return 0;
    bump(C_IP_TX_PUSH);

#if MODE != MODE_PUSH
    struct ring_value *peer = m_tcp_tx.lookup(&key);
    if (!peer) { bump(C_NORING_BASE + PI_T2); return 0; }
    drain(ctx, peer, &key, PAIR_T2, PI_T2, E, ts, 0, P_MID);
#endif
    return 0;
}

/* ═══════════════════════════ RX 경로 ═══════════════════════════ */

/* ── IP RX : push (T6 의 시작점) ── */

int k_ip_rx(struct pt_regs *ctx)
{
    struct sk_buff *skb = (struct sk_buff *)PT_REGS_PARM1(ctx);

    struct hdrs h = {};
    parse_skb(skb, &h);
    if (!h.ok) {
        bump(h.frag ? C_FRAG_SKIP : C_PF_IP_RX);
        return 0;
    }
    if (h.fallback) bump(C_TOTLEN_FB);
    if (!h.payload) { bump(C_P0_IP_RX); return 0; }

    struct flow_key key = {};                    /* RX: dst = 로컬 */
    key.laddr = h.daddr; key.raddr = h.saddr;
    key.lport = h.dport; key.rport = h.sport;
    if (!port_ok(&key)) return 0;

    struct ring_value *v = m_ip_rx_get(&key);
    if (v && ring_push(v, h.seq + h.payload,
                       bpf_ktime_get_boot_ns(), C_IP_RX_DISC))
        bump(C_IP_RX_PUSH);
    return 0;
}

/* ── TCP RX : push + drain(m_ip_rx) -> T6 ── */

int k_tcp_rx(struct pt_regs *ctx)
{
    struct sk_buff *skb = (struct sk_buff *)PT_REGS_PARM1(ctx);

    struct hdrs h = {};
    parse_skb(skb, &h);
    if (!h.ok) {
        bump(h.frag ? C_FRAG_SKIP : C_PF_TCP_RX);
        return 0;
    }
    if (h.fallback) bump(C_TOTLEN_FB);
    if (!h.payload) { bump(C_P0_TCP_RX); return 0; }

    struct flow_key key = {};
    key.laddr = h.daddr; key.raddr = h.saddr;
    key.lport = h.dport; key.rport = h.sport;
    if (!port_ok(&key)) return 0;

    u32 E  = h.seq + h.payload;
    u64 ts = bpf_ktime_get_boot_ns();

    struct ring_value *self = m_tcp_rx_get(&key);
    if (!self) return 0;
    if (!ring_push(self, E, ts, C_TCP_RX_DISC)) return 0;
    bump(C_TCP_RX_PUSH);

#if MODE != MODE_PUSH
    struct ring_value *peer = m_ip_rx.lookup(&key);
    if (!peer) { bump(C_NORING_BASE + PI_T6); return 0; }
    drain(ctx, peer, &key, PAIR_T6, PI_T6, E, ts, 0, P_MID);
#endif
    return 0;
}

/* ── Socket RX : push(state) + drain(m_tcp_rx) -> T7 ── */

int k_recvmsg(struct pt_regs *ctx)
{
    struct socket *sock = (struct socket *)PT_REGS_PARM1(ctx);
    struct sock *sk = tcp_sk_from_socket(sock);
    if (!sk) return 0;

    struct stash_t s = {};
    key_from_sk(sk, &s.key);
    if (!port_ok(&s.key)) return 0;

    s.sk = (u64)sk;
    s.ts = bpf_ktime_get_boot_ns();             /* 진입 시각 */

    u32 tid = bpf_get_current_pid_tgid();
    stash_rx.update(&tid, &s);
    return 0;
}

int kr_recvmsg(struct pt_regs *ctx)
{
    u32 tid = bpf_get_current_pid_tgid();
    struct stash_t *s = stash_rx.lookup(&tid);
    if (!s) return 0;

    int ret = PT_REGS_RC(ctx);
    if (ret <= 0) { stash_rx.delete(&tid); return 0; }

    u32 E = 0;
    bpf_probe_read_kernel(&E, sizeof(E),
        (void *)(s->sk + offsetof(struct tcp_sock, copied_seq)));

    u64 ts_ret = bpf_ktime_get_boot_ns();       /* 반환 시각 — 아티팩트 비교용 */

    struct state_value *self = m_sock_rx_get(&s->key);
    if (!self) { stash_rx.delete(&tid); return 0; }
    if (!state_push(self, E, C_SOCK_RX_DISC)) { stash_rx.delete(&tid); return 0; }
    bump(C_SOCK_RX_PUSH);

#if MODE != MODE_PUSH
    struct ring_value *peer = m_tcp_rx.lookup(&s->key);
    if (!peer) { bump(C_NORING_BASE + PI_T7); stash_rx.delete(&tid); return 0; }

    /* 지연 계산에는 진입 시각을 쓴다(원본 동일). 블로킹 수신에서는 음수가
       되며, 그 사실 자체가 T7 의 정의 문제를 드러낸다. 반환 시각도 같이
       실어 보내 아티팩트 크기를 사용자 공간에서 정량화할 수 있게 한다. */
    drain(ctx, peer, &s->key, PAIR_T7, PI_T7, E, s->ts, ts_ret, P_SOCK);
#endif

    stash_rx.delete(&tid);
    return 0;
}
"""

# ── 계층별 맵 getter 생성 ──
# BCC rewriter 는 매크로 전개 위치의 맵 함수 호출을 재작성하지 못하므로
# ("cannot use map function inside a macro") C 매크로 대신 여기서 만든다.

_RING_GETTER = r"""
/* @COMMENT@ */
BPF_HASH(@NAME@, struct flow_key, struct ring_value, MAX_FLOWS);
static AI struct ring_value *@NAME@_get(struct flow_key *k)
{
    struct ring_value *v = @NAME@.lookup(k);
    if (v) return v;
    u32 z = 0;
    struct ring_value *ini = ring_scratch.lookup(&z);
    if (!ini) { bump(C_SCRATCH_FAIL); return NULL; }
    ring_init(ini);
    @NAME@.insert(k, ini);
    v = @NAME@.lookup(k);
    if (!v) bump(C_CREATE_FAIL);
    return v;
}
"""

_STATE_GETTER = r"""
/* @COMMENT@ */
BPF_HASH(@NAME@, struct flow_key, struct state_value, MAX_FLOWS);
static AI struct state_value *@NAME@_get(struct flow_key *k)
{
    struct state_value *v = @NAME@.lookup(k);
    if (v) return v;
    u32 z = 0;
    struct state_value *ini = state_scratch.lookup(&z);
    if (!ini) { bump(C_SCRATCH_FAIL); return NULL; }
    state_init(ini);
    @NAME@.insert(k, ini);
    v = @NAME@.lookup(k);
    if (!v) bump(C_CREATE_FAIL);
    return v;
}
"""

_MAPS = (
    ("ring",  "m_sock_tx", "TCP TX 가 드레인 -> T1"),
    ("ring",  "m_tcp_tx",  "IP TX 가 드레인 -> T2"),
    ("state", "m_ip_tx",   "링 없음 (TX 종점)"),
    ("ring",  "m_ip_rx",   "TCP RX 가 드레인 -> T6"),
    ("ring",  "m_tcp_rx",  "Socket RX 가 드레인 -> T7"),
    ("state", "m_sock_rx", "링 없음 (RX 종점)"),
)

_getters = "".join(
    (_RING_GETTER if kind == "ring" else _STATE_GETTER)
    .replace("@NAME@", name).replace("@COMMENT@", comment)
    for kind, name, comment in _MAPS)

bpf_text = bpf_text.replace("__MAP_GETTERS__", _getters)

bpf_text = (bpf_text
            .replace("__K__", str(K))
            .replace("__P_SOCK__", str(args.p_sock))
            .replace("__P_MID__", str(args.p_mid))
            .replace("__P_MAX__", str(P_MAX))
            .replace("__MAX_FLOWS__", str(args.max_flows))
            .replace("__MAX_HIST__", str(args.max_flows * 4))
            .replace("__PORT__", str(args.port))
            .replace("__WITH_CNT__", "0" if args.no_counters else "1")
            .replace("__MODE__", str(MODE_NUM)))

# C 의 #define 순서와 Python C_INDEX 가 어긋나면 진단 출력이 통째로 거짓이
# 되므로, 로드 전에 검증한다.
_defs = {}
for line in bpf_text.splitlines():
    t = line.split()
    if len(t) >= 3 and t[0] == "#define" and t[1].startswith("C_") \
            and t[2].lstrip("-").isdigit():
        _defs[t[1]] = int(t[2])
if _defs.get("C_NCNT") != len(C_INDEX):
    sys.exit(f"카운터 개수 불일치: C_NCNT={_defs.get('C_NCNT')} "
             f"vs C_INDEX={len(C_INDEX)}")
for _n, _i in (("C_MATCH_BASE", 12), ("C_NORING_BASE", 16),
               ("C_PEXH_BASE", 20), ("C_NEG_BASE", 24), ("C_TORN", 41)):
    if _defs.get(_n) != _i:
        sys.exit(f"카운터 인덱스 불일치: {_n}={_defs.get(_n)} (기대 {_i})")

b = BPF(text=bpf_text)
b.attach_kprobe(event="sock_sendmsg", fn_name="k_sendmsg")
b.attach_kretprobe(event="sock_sendmsg", fn_name="kr_sendmsg", maxactive=1024)
b.attach_kprobe(event=TCP_TX_FN, fn_name="k_tcp_tx")
b.attach_kprobe(event=IP_TX_FN,  fn_name="k_ip_tx")
b.attach_kprobe(event=IP_RX_FN,  fn_name="k_ip_rx")
b.attach_kprobe(event=TCP_RX_FN, fn_name="k_tcp_rx")
b.attach_kprobe(event="sock_recvmsg", fn_name="k_recvmsg")
b.attach_kretprobe(event="sock_recvmsg", fn_name="kr_recvmsg", maxactive=1024)

# ─────────────────────────── 사용자 공간 ───────────────────────────

PAIRS = (1, 2, 6, 7)
PAIR_NAME = {1: "T1 sock->tcp", 2: "T2 tcp->ip", 6: "T6 ip->tcp", 7: "T7 tcp->sock"}
NBUCKET = 160

lost_events = 0
stop = False


class Acc:
    """스트리밍 통계 + 백분위용 예비수조.

    raw 모드에서 표본을 전부 리스트에 담으면 장시간 실행 시 메모리가
    선형으로 늘어난다. n <= max_samples 이면 전수, 초과하면 균등 표집
    (algorithm R) 으로 유지한다 — 백분위는 여전히 불편추정이다.
    """
    __slots__ = ("n", "neg", "sum", "min", "max",
                 "fsum", "fmax", "res", "cap", "seen")

    def __init__(self, cap):
        self.n = 0
        self.neg = 0
        self.sum = 0
        self.min = None
        self.max = None
        self.fsum = 0
        self.fmax = 0
        self.res = []
        self.cap = cap
        self.seen = 0

    def add(self, lat, fanout):
        self.n += 1
        self.fsum += fanout
        if fanout > self.fmax:
            self.fmax = fanout
        if lat < 0:
            self.neg += 1
            return
        self.sum += lat
        if self.min is None or lat < self.min:
            self.min = lat
        if self.max is None or lat > self.max:
            self.max = lat
        self.seen += 1
        if len(self.res) < self.cap:
            self.res.append(lat)
        else:
            j = random.randrange(self.seen)
            if j < self.cap:
                self.res[j] = lat

    @property
    def pos(self):
        return self.n - self.neg

    def pct(self, q):
        if not self.res:
            return None
        s = sorted(self.res)
        i = max(0, min(len(s) - 1, int(-(-len(s) * q // 1)) - 1))
        return s[i]

    def mean(self):
        return self.sum / self.pos if self.pos else None


glob = {p: Acc(args.max_samples) for p in PAIRS}
perflow = {}                      # (laddr, lport, raddr, rport, pair) -> Acc
t7_ret = Acc(args.max_samples)    # T7 을 반환 시각 기준으로 다시 계산한 값

csv_f, csv_rows = None, 0
if args.csv:
    csv_f = open(args.csv, "w", buffering=1 << 20)
    csv_f.write("pair,peer_ts,self_ts,self_ts_ret,lat_ns,"
                "laddr,lport,raddr,rport,peer_E,self_E,fanout\n")


def inet(a):
    return ".".join(str((a >> s) & 0xFF) for s in (0, 8, 16, 24))


def handle(cpu, data, size):
    global csv_rows
    e = b["events"].event(data)
    lat = e.lat                      # s64 → Python int (부호 유지)

    glob[e.pair].add(lat, e.fanout)
    fk = (e.laddr, e.lport, e.raddr, e.rport, e.pair)
    acc = perflow.get(fk)
    if acc is None:
        acc = perflow[fk] = Acc(args.flow_samples)
    acc.add(lat, e.fanout)

    if e.pair == 7 and e.self_ts_ret:
        t7_ret.add(e.self_ts_ret - e.peer_ts, e.fanout)

    if csv_f:
        csv_f.write(f"{e.pair},{e.peer_ts},{e.self_ts},{e.self_ts_ret},{lat},"
                    f"{inet(e.laddr)},{e.lport},{inet(e.raddr)},{e.rport},"
                    f"{e.peer_E},{e.self_E},{e.fanout}\n")
        csv_rows += 1
        if csv_rows % 2000 == 0:
            csv_f.flush()

    if not args.quiet and glob[e.pair].n <= 5:
        print(f"{PAIR_NAME[e.pair]:<13} {inet(e.laddr)}:{e.lport} -> "
              f"{inet(e.raddr)}:{e.rport}  lat={lat/1e6:9.3f} ms  "
              f"fanout={e.fanout}")


def on_lost(n):
    """perf 버퍼 유실. rev.1 은 이걸 등록하지 않아 표본이 조용히 사라졌다."""
    global lost_events
    lost_events += n


def cnt_val(tbl, i):
    v = tbl[i]
    try:
        return sum(int(x) for x in v)      # PERCPU_ARRAY
    except TypeError:
        return int(v.value)                # ARRAY


def ms(v):
    return "        -" if v is None else f"{v/1e6:9.3f}"


def print_acc_table(title, rows):
    """rows: [(label, Acc)]"""
    print(f"\n{title}")
    print("-" * 100)
    print(f"{'구간':<13}{'n':>9}{'음수':>8}{'p50 ms':>10}{'p90 ms':>10}"
          f"{'p99 ms':>10}{'평균 ms':>10}{'최소 ms':>10}{'최대 ms':>10}"
          f"{'fanout':>8}{'max':>5}")
    for label, a in rows:
        if a.n == 0:
            print(f"{label:<13}{0:>9}")
            continue
        print(f"{label:<13}{a.n:>9}{a.neg:>8}"
              f"{ms(a.pct(.50)):>10}{ms(a.pct(.90)):>10}{ms(a.pct(.99)):>10}"
              f"{ms(a.mean()):>10}{ms(a.min):>10}{ms(a.max):>10}"
              f"{a.fsum/a.n:>8.2f}{a.fmax:>5}")


def slot_lo(s):
    """히스토그램 슬롯의 하한값(ns). 옥타브당 4칸이므로 버킷 폭 약 18.9%."""
    if s < 2:
        return s
    l, sub = s // 4, s % 4
    if l < 2:
        return 1 << l
    return (4 + sub) << (l - 2)


def hist_pct(buckets, total, q):
    if total == 0:
        return None
    target = -(-total * q // 1)
    acc = 0
    # 하한을 그대로 반환하면 버킷 폭만큼(최대 18.9%) 체계적으로 낮게 나온다.
    # 기하 중심(하한 x 2^(1/8))을 쓰면 편향이 절반 이하로 줄어든다.
    center = 2.0 ** 0.125
    for s, c in enumerate(buckets):
        acc += c
        if acc >= target:
            return slot_lo(s) * center
    return slot_lo(len(buckets) - 1) * center


def dump_ring_stats():
    """rev.1 은 커널에서 세기만 하고 읽지 않았던 플로우별 계측.

    last_E 를 함께 낸다 — 계층 간 바이트 보존 검사(설계 10.4절)의 입력이다.
    TX 는 sock_tx >= tcp_tx >= ip_tx, RX 는 ip_rx >= tcp_rx >= sock_rx 순으로
    단조여야 하고, 차이는 in-flight 바이트로 설명되어야 한다.
    """
    print("\n플로우별 링 상태 (커널 맵 직접 읽기)")
    print("-" * 100)
    print(f"{'맵':<12}{'flow':<44}{'last_E':>12}{'head':>9}{'tail':>9}"
          f"{'drop':>8}{'discard':>8}{'inv':>5}")
    any_row = False
    for name in ("m_sock_tx", "m_tcp_tx", "m_ip_rx", "m_tcp_rx"):
        try:
            items = list(b[name].items())
        except Exception as e:
            print(f"  {name}: 읽기 실패 ({e})")
            continue
        for k, v in items:
            any_row = True
            flow = (f"{inet(k.laddr)}:{k.lport} -> "
                    f"{inet(k.raddr)}:{k.rport}")
            print(f"{name:<12}{flow:<44}{v.last_E:>12}{v.head:>9}{v.tail:>9}"
                  f"{v.drop_cnt:>8}{v.discard_cnt:>8}{v.invariant_cnt:>5}")
    for name in ("m_ip_tx", "m_sock_rx"):
        try:
            items = list(b[name].items())
        except Exception as e:
            print(f"  {name}: 읽기 실패 ({e})")
            continue
        for k, v in items:
            any_row = True
            flow = (f"{inet(k.laddr)}:{k.lport} -> "
                    f"{inet(k.raddr)}:{k.rport}")
            print(f"{name:<12}{flow:<44}{v.last_E:>12}{'-':>9}{'-':>9}"
                  f"{'-':>8}{v.discard_cnt:>8}{'-':>5}")
    if not any_row:
        print("  (엔트리 없음 — 훅이 한 번도 안 걸렸다는 뜻)")


def dump_hist():
    tbl = b["hist"]
    rows = {}
    for k, v in tbl.items():
        key = (k.flow.laddr, k.flow.lport, k.flow.raddr, k.flow.rport, k.pair)
        rows[key] = v
    if not rows:
        print("\n(히스토그램이 비어 있습니다)")
        return

    print("\n계층쌍 x 플로우 지연 (커널 내 집계, 버킷 해상도 약 19%)")
    print("-" * 108)
    print(f"{'구간':<13}{'flow':<38}{'n':>9}{'음수':>7}"
          f"{'p50 ms':>10}{'p90 ms':>10}{'p99 ms':>10}{'평균 ms':>10}"
          f"{'fanout':>8}{'max':>5}")
    for key in sorted(rows, key=lambda x: (x[4], x)):
        v = rows[key]
        laddr, lport, raddr, rport, pair = key
        flow = f"{inet(laddr)}:{lport} -> {inet(raddr)}:{rport}"
        pos = v.n - v.neg
        bk = list(v.b)
        mean = v.sum / pos if pos else None
        print(f"{PAIR_NAME.get(pair, str(pair)):<13}{flow:<38}"
              f"{v.n:>9}{v.neg:>7}"
              f"{ms(hist_pct(bk, pos, .50)):>10}"
              f"{ms(hist_pct(bk, pos, .90)):>10}"
              f"{ms(hist_pct(bk, pos, .99)):>10}"
              f"{ms(mean):>10}"
              f"{v.fanout_sum/v.n:>8.2f}{v.fanout_max:>5}")


done = False


def summary():
    global done
    if done:
        return
    done = True

    if csv_f and not csv_f.closed:
        csv_f.flush()
        csv_f.close()

    print("\n" + "=" * 100)
    print(f"모드={args.mode}  K={K}  P_sock={args.p_sock}  P_mid={args.p_mid}  "
          f"카운터={'off' if args.no_counters else 'on'}")
    if csv_f:
        print(f"CSV: {args.csv}  ({csv_rows} 행)")
    if lost_events:
        print(f"!! perf 이벤트 유실: {lost_events} — 아래 통계는 유실분을 "
              f"제외한 것이며 편향되어 있다. page_cnt 를 늘리거나 "
              f"--mode hist 를 쓸 것")

    if args.mode == "hist":
        dump_hist()
    elif args.mode == "raw":
        print_acc_table("전체 (플로우 합산 — 참고용)",
                        [(PAIR_NAME[p], glob[p]) for p in PAIRS])
        if perflow:
            rows = []
            for (la, lp, ra, rp, pair) in sorted(perflow,
                                                 key=lambda x: (x[4], x)):
                a = perflow[(la, lp, ra, rp, pair)]
                rows.append((f"{PAIR_NAME[pair][:2]} "
                             f"{inet(la)}:{lp}->{inet(ra)}:{rp}", a))
            print("\n플로우별 (제어 연결과 데이터 연결을 구분해서 볼 것)")
            print("-" * 100)
            print(f"{'구간/flow':<44}{'n':>8}{'음수':>7}{'p50 ms':>10}"
                  f"{'p99 ms':>10}{'평균 ms':>10}{'fanout':>8}{'max':>5}")
            for label, a in rows:
                if a.n == 0:
                    continue
                print(f"{label:<44}{a.n:>8}{a.neg:>7}"
                      f"{ms(a.pct(.50)):>10}{ms(a.pct(.99)):>10}"
                      f"{ms(a.mean()):>10}{a.fsum/a.n:>8.2f}{a.fmax:>5}")

        if glob[7].n:
            a, r = glob[7], t7_ret
            print("\nT7 타임스탬프 정의 문제")
            print("-" * 100)
            print(f"  진입 시각 기준  p50 = {ms(a.pct(.50))} ms   "
                  f"음수 표본 {a.neg}/{a.n}")
            print(f"  반환 시각 기준  p50 = {ms(r.pct(.50))} ms   "
                  f"음수 표본 {r.neg}/{r.n}")
            print("  진입 시각 기준 음수 표본은 블로킹 recvmsg 가 데이터 도착보다")
            print("  먼저 진입한 경우다. 이 비율이 높으면 '진입 시각 기준 T7' 은")
            print("  계층 간 지연이 아니라 애플리케이션 대기 시간을 재고 있는 것이다.")
    else:
        print("\npush 모드 — 지연값을 계산하지 않는다 (훅 비용 기준선 측정용).")

    if not args.no_counters:
        print("\n진단 카운터")
        print("-" * 100)
        c = b["cnt"]
        for i, name in enumerate(C_INDEX):
            val = cnt_val(c, i)
            mark = "  <<<" if (val and i in ALARM) else ""
            print(f"  [{i:>2}] {name:<24} {val:>14}{mark}")
    else:
        print("\n(--no-counters: 진단 카운터가 컴파일 타임에 제거되었다)")

    dump_ring_stats()
    print("=" * 100)


def on_sigint(sig, frm):
    global stop
    stop = True


signal.signal(signal.SIGINT, on_sigint)
signal.signal(signal.SIGTERM, on_sigint)

print(f"attached  mode={args.mode}  K={K}  P_sock={args.p_sock} "
      f"P_mid={args.p_mid}  max_flows={args.max_flows}  "
      f"port={args.port if args.port else 'all'}")
print(f"  TX  sock_sendmsg -> {TCP_TX_FN} -> {IP_TX_FN}")
print(f"  RX  {IP_RX_FN} -> {TCP_RX_FN} -> sock_recvmsg")
if csv_f:
    print(f"  CSV -> {args.csv}")
print("  주의: T7 은 소프트IRQ/프로세스 컨텍스트 경합이 미해결이다. "
      "[41] 을 확인할 것")
if args.duration:
    print(f"\n{args.duration:g} 초 측정\n")
else:
    print("\n트래픽 발생 후 Ctrl-C\n")

if args.mode == "raw":
    b["events"].open_perf_buffer(handle, page_cnt=256, lost_cb=on_lost)

deadline = time.monotonic() + args.duration if args.duration else None
try:
    while not stop:
        if args.mode == "raw":
            b.perf_buffer_poll(timeout=200)
        else:
            time.sleep(0.2)
        if deadline and time.monotonic() >= deadline:
            break
except KeyboardInterrupt:
    pass

summary()