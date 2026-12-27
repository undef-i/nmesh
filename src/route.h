#pragma once
#include "config.h"
#include "uthash.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#define RTT_UNK UINT32_MAX
#define RTO_MIN 200U
#define RTO_MAX 30000U
#define RTO_INIT 1000U
#define RT_M_INF 0xFFFFU
#define RT_F_INF INT32_MAX
#define RT_MTU_MIN_V4 CFG_PHYS_MTU_MIN_V4
#define RT_MTU_MIN_V6 CFG_PHYS_MTU_MIN_V6
#define TNL_OH_MAX (RT_MTU_MIN_V6 - sizeof (FragHdr) - FRAG_OFF_UNIT)
#define RT_MTU_MIN CFG_PHYS_MTU_MIN
#define RT_MTU_MAX 65535U
#define RT_PRB_BST 5U
#define RT_PRB_MAX 3U
#define RT_HL_INTV 10000ULL
#define RT_GHS_HL 30ULL
#define RT_GHS_TS (RT_HL_INTV * RT_GHS_HL)
#define RT_PRB_INTV 5000ULL
#define RT_KA_TMO (4 * RT_PRB_INTV)
#define RT_KA_INTV 25000ULL
#define RT_PRB_TMO 15000ULL
#define RT_STL_HL 6ULL
#define RT_REL_STL_HL 12ULL
#define RT_REL_DED_HL 24ULL
#define RT_DED_HL 30ULL
#define RT_REL_STL (RT_HL_INTV * RT_REL_STL_HL)
#define RT_REL_DED (RT_HL_INTV * RT_REL_DED_HL)
#define RT_STL_TS (RT_HL_INTV * RT_STL_HL)
#define RT_DED_TS (RT_HL_INTV * RT_DED_HL)
#define RT_CAND_AGE RT_DED_TS
#define RT_METRIC_WIN_BINS (RT_GHS_TS / RT_PRB_INTV)

#if (RT_GHS_TS % RT_PRB_INTV) != 0
#error "RT_GHS_TS must be divisible by RT_PRB_INTV for window bins"
#endif

typedef enum
{
  RT_ACT = 0,
  RT_PND = 1,
  RT_DED = 2,
} RtSt;

typedef enum
{
  MTU_ST_B = 0,
  MTU_ST_S = 1,
  MTU_ST_F = 2,
} MtuSt;

typedef enum
{
  BHCK_NONE = 0,
  BHCK_BASE = 1,
  BHCK_CONFIRM = 2
} BhckSt;

typedef struct
{
  uint8_t mac[6];
  uint8_t ep_ip[16];
  uint16_t ep_port;
  uint64_t ver;
  uint64_t sid;
  int32_t adv_m;
  uint8_t adv_loss;
  int32_t rt_m;
  uint8_t nhop_mac[6];
  RtSt state;
  bool is_static;
  uint8_t tp_mask;
  uint64_t pong_ts;
  uint64_t rx_ts;
  uint64_t tx_ts;
  uint32_t srtt;
  uint32_t rttvar;
  uint32_t rto;
  uint32_t sm_m;
  uint64_t rtt_win_id[RT_METRIC_WIN_BINS];
  uint32_t rtt_win_min[RT_METRIC_WIN_BINS];
  uint64_t fwd_win_id[RT_METRIC_WIN_BINS];
  int64_t fwd_win_min[RT_METRIC_WIN_BINS];
  uint32_t r2d;
  uint8_t path_len;
  uint64_t path[ADV_PATH_MAX];
  uint16_t mtu_lkg;
  uint16_t mtu_ukb;
  uint16_t peer_rev_mtu;
  MtuSt mtu_st;
  BhckSt bhck;
  uint64_t prb_i_ts;
  uint16_t prb_mtu;
  uint32_t prb_id;
  uint8_t prb_tx;
  uint64_t prb_tx_ts;
  uint64_t prb_ddl;
  uint64_t vfy_ts;
  uint64_t hld_ts;
  uint64_t prb_ts;
  uint64_t prb_wts;
  uint64_t prb_tok;
  uint64_t prb_tok_prv;
  uint64_t prb_win_id[RT_METRIC_WIN_BINS];
  uint32_t prb_win_tx[RT_METRIC_WIN_BINS];
  uint32_t prb_win_rx[RT_METRIC_WIN_BINS];
  uint32_t loss_pct;
  bool loss_ok;
  uint64_t pnd_ts;
  uint64_t hp_ts;
  uint64_t dat_ts;
  uint64_t unp_ts;
  uint64_t adv_ts;
  uint8_t ibs_ckie[IBS_CKIE_SZ];
  bool ibs_ckie_ok;
} Re;

typedef struct Pth
{
  uint8_t ep_ip[16];
  uint16_t ep_port;
  uint64_t ver;
  uint64_t sid;
  int32_t adv_m;
  uint8_t adv_loss;
  int32_t rt_m;
  uint8_t nhop_mac[6];
  RtSt state;
  bool is_static;
  uint8_t tp_mask;
  uint64_t pong_ts;
  uint64_t rx_ts;
  uint64_t tx_ts;
  uint32_t srtt;
  uint32_t rttvar;
  uint32_t rto;
  uint32_t sm_m;
  uint32_t r2d;
  uint8_t path_len;
  uint64_t path[ADV_PATH_MAX];
  uint16_t mtu_lkg;
  uint16_t mtu_ukb;
  uint16_t peer_rev_mtu;
  MtuSt mtu_st;
  BhckSt bhck;
  uint64_t prb_i_ts;
  uint16_t prb_mtu;
  uint32_t prb_id;
  uint8_t prb_tx;
  uint64_t prb_tx_ts;
  uint64_t prb_ddl;
  uint64_t vfy_ts;
  uint64_t hld_ts;
  uint64_t prb_ts;
  uint64_t prb_wts;
  uint64_t prb_tok;
  uint32_t loss_pct;
  bool loss_ok;
  uint64_t pnd_ts;
  uint64_t hp_ts;
  uint64_t dat_ts;
  struct Pth *next;
} Pth;

typedef struct RtMap
{
  uint8_t mac[6];
  Pth *paths;
  Pth *sel_dir_pth;
  Pth *sel_rel_pth;
  bool has_pnd_dir;
  UT_hash_handle hh;
  struct RtMap *pool_next;
} RtMap;

typedef struct
{
  uint8_t mac[6];
  uint64_t last_ver;
  bool no_dir;
  uint64_t gc_ts;
} SrcEnt;

typedef struct
{
  uint8_t ip[16];
  uint16_t port;
  uint64_t fs_ts;
  bool pv;
} PAnc;

typedef struct
{
  PAnc *re_arr;
  int cnt;
  int cap;
} PPool;

typedef struct Rt
{
  RtMap *map;
  Re *re_arr;
  uint32_t cnt;
  uint32_t cap;
  SrcEnt *sources;
  uint32_t src_cnt;
  uint32_t src_cap;
  uint8_t our_mac[6];
  uint32_t prb_nxt_id;
  uint16_t mtu_ub;
  uint16_t mtu_base;
  bool mtu_probe;
  bool map_dirty;
  bool adv_dirty;
  uint64_t boot_ts;
  uint64_t loc_last_ts;
  uint64_t sync_rev;
  uint64_t adv_tx_cnt;
  uint64_t ping_tx_cnt;
  uint64_t pong_tx_cnt;
  uint64_t hp_tx_cnt;
  uint64_t ctrl_tx_b;
  uint64_t ctrl_rx_b;
  uint64_t ctrl_last_ts;
  uint64_t ctrl_last_tx_b;
  uint64_t ctrl_last_rx_b;
  uint64_t ctrl_now_tx_bps;
  uint64_t ctrl_now_rx_bps;
  uint64_t ckie_fail_cnt;
  uint64_t ibs_drop_cnt;
  uint64_t rp_drop_cnt;
  uint64_t rp_kn_drop_cnt;
  uint64_t rp_un_drop_cnt;
  uint64_t aead_drop_cnt;
  uint64_t aead_un_drop_cnt;
  uint64_t aead_au_drop_cnt;
  uint64_t aead_pr_drop_cnt;
  uint64_t oth_drop_cnt;
  uint64_t bad_drop_cnt;
  Pth *pth_pool;
  RtMap *rtm_pool;
} Rt;

typedef enum
{
  RT_DIR = 0,
  RT_REL,
  RT_VP,
  RT_NONE,
} RtDecT;

typedef struct
{
  RtDecT type;

  union
  {
    struct
    {
      uint8_t ip[16];
      uint16_t port;
    } dir;

    struct
    {
      uint8_t relay_ip[16];
      uint16_t relay_port;
      uint8_t relay_mac[6];
    } rel;
  };
} RtDec;

void rt_init (Rt *t);
void rt_free (Rt *t);
int rt_cpy (Rt *dst, const Rt *src);
void rt_upd (Rt *t, const Re *re, uint64_t sys_ts);
bool rt_dir_fnd (Rt *t, const uint8_t dst_mac[6], Re *out);
bool rt_dir_is_sel (Rt *t, const Re *re);
bool rt_rel_is_sel (Rt *t, const Re *re);
bool rt_loss_pct_get (const Re *re, uint32_t *out_pct);
void rt_prb_tx_note (Re *re, uint64_t sys_ts);
bool rt_ka_due (const Re *re, uint64_t sys_ts);
bool rt_ka_dead (const Re *re, uint64_t sys_ts);
bool rt_fwd_unp (const Re *re, uint64_t sys_ts);
void rt_rtt_upd (Rt *t, const uint8_t peer_mac[6], const uint8_t ip[16],
                 uint16_t port, uint32_t rtt_ms, int64_t fwd_obs,
                 bool has_fwd, uint64_t sys_ts, bool live);
bool rt_ping_sample_upd (Rt *t, const uint8_t peer_mac[6], uint64_t prb_tok,
                         uint32_t rtt_ms, int64_t fwd_obs, bool has_fwd,
                         const uint8_t *ep_ip, uint16_t ep_port,
                         uint64_t sys_ts);
void rt_ep_upd (Rt *t, const uint8_t mac[6], const uint8_t ip[16],
                uint16_t port, uint8_t tp_mask, uint64_t sys_ts);
void rt_rx_ack (Rt *t, const uint8_t ip[16], uint16_t port, uint64_t sys_ts);
void rt_tx_ack (Rt *t, const uint8_t ip[16], uint16_t port, uint64_t sys_ts);
bool rt_dat_upd (Rt *t, const uint8_t ip[16], uint16_t port, uint64_t sys_ts);
RtDec rt_sel (Rt *t, const uint8_t dst_mac[6], bool is_p2p);
uint16_t rt_mtu_ub (const Rt *t);
uint16_t rt_dir_mtu_adv (const Rt *t, const Re *re);
uint16_t rt_dir_mtu_get (const Rt *t, const Re *re);
uint16_t rt_mtu (const Rt *t, const RtDec *sel);
void rt_mtu_probe_set (Rt *t, bool is_on);
void rt_mtu_probe_idle (Rt *t);
bool rt_mprb_rdy (Rt *t, uint64_t sys_ts, Re *out_re, uint16_t *prb_mtu,
                  uint32_t *prb_id);
void rt_pmtu_ack_ep (Rt *t, const uint8_t ip[16], uint16_t port,
                     uint32_t probe_id, uint16_t probe_mtu, uint64_t sys_ts);
void rt_pmtu_ptb_ep (Rt *t, const uint8_t ip[16], uint16_t port, uint16_t pmtu,
                     uint64_t sys_ts);
void rt_mtu_tk (Rt *t, uint64_t sys_ts);
void rt_pmtu_ub_set (Rt *t, uint16_t mtu);
void rt_pmtu_base_set (Rt *t, uint16_t mtu);
void rt_peer_rev_mtu_set (Rt *t, const uint8_t peer_mac[6],
                          uint16_t peer_rev_mtu);
void rt_emsg_hnd (Rt *t, const uint8_t ip[16], uint16_t port,
                  size_t atmpt_plen, uint64_t sys_ts);
void rt_unr_hnd (Rt *t, const uint8_t ip[16], uint16_t port, uint64_t sys_ts);
RtMap *rt_map_all (Rt *t);
Pth *rt_map_pick (Rt *t, RtMap *re, bool is_p2p);
int32_t rt_pth_metric (Rt *t, const Pth *pth);
void rt_prn_st (Rt *t, const Cfg *cfg, uint64_t sys_ts);
void rt_src_gc (Rt *t, uint64_t sys_ts);
void rt_src_upd_auth (Rt *t, const uint8_t mac[6],
                      uint64_t ver, bool no_dir,
                      bool can_clear_no_dir, uint64_t sys_ts);
bool rt_src_no_dir (const Rt *t, const uint8_t mac[6]);
bool rt_src_no_dir_known (const Rt *t, const uint8_t mac[6],
                          bool *out_no_dir);
uint8_t rt_ep_tp_mask (const Rt *t, const uint8_t ip[16], uint16_t port);
bool rt_ep_peer_mac (const Rt *t, const uint8_t ip[16], uint16_t port,
                     uint8_t out_mac[6]);
bool rt_peer_ep_fnd (const Rt *t, const uint8_t peer_mac[6],
                     uint8_t out_ip[16], uint16_t *out_port);
void rt_dir_hint_prune (Rt *t, const uint8_t mac[6]);
void rt_dir_adv_note (Rt *t, const uint8_t mac[6], const uint8_t ip[16],
                      uint16_t port, uint64_t sys_ts);
Re *rt_dir_ent (Rt *t, const uint8_t mac[6]);
void rt_dir_del (Rt *t, const uint8_t mac[6]);
void rt_adm_sess (Rt *t, const uint8_t mac[6], uint64_t new_sid,
                  uint64_t sys_ts);
void pp_init (PPool *p);
void pp_free (PPool *p);
void pp_add (PPool *p, const uint8_t ip[16], uint16_t port, uint64_t sys_ts,
             bool proven);
void pp_gc (PPool *p, uint64_t sys_ts);
void rt_adv_dirty_set (Rt *t);
