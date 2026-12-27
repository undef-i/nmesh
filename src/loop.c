#include "loop.h"
#include "adv.h"
#include "adm.h"
#include "bogon.h"
#include "config.h"
#include "crypto.h"
#include "forward.h"
#include "frag.h"
#include "nbr.h"
#include "pkt.h"
#include "gro.h"
#include "mss.h"
#include "packet.h"
#include "replay.h"
#include "route.h"
#include "tap.h"
#include "tcp.h"
#include "udp.h"
#include "utils.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <linux/virtio_net.h>
#include <limits.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/timerfd.h>
#include <sys/uio.h>
#include <termios.h>
#include <unistd.h>

#define UDP_ERR_EV_CAP 64

typedef struct
{
  uint8_t ip[16];
  uint16_t port;
  size_t plen;
  uint8_t is_unr;
} UdpErrEv;

static UdpErrEv g_udp_err_ev[UDP_ERR_EV_CAP];
static uint32_t g_udp_err_hd = 0;
static uint32_t g_udp_err_cnt = 0;
static pthread_mutex_t g_udp_err_lk = PTHREAD_MUTEX_INITIALIZER;

static void
udp_err_ev_push (const uint8_t dst_ip[16], uint16_t dst_port, size_t plen,
                 bool is_unr)
{
  pthread_mutex_lock (&g_udp_err_lk);
  if (g_udp_err_cnt < UDP_ERR_EV_CAP)
    {
      UdpErrEv *ev
          = &g_udp_err_ev[(g_udp_err_hd + g_udp_err_cnt) % UDP_ERR_EV_CAP];
      memcpy (ev->ip, dst_ip, 16);
      ev->port = dst_port;
      ev->plen = plen;
      ev->is_unr = is_unr ? 1 : 0;
      g_udp_err_cnt++;
    }
  pthread_mutex_unlock (&g_udp_err_lk);
}

static void
udp_err_ev_drain (Rt *rt, uint64_t ts)
{
  UdpErrEv evs[UDP_ERR_EV_CAP];
  uint32_t n = 0;
  pthread_mutex_lock (&g_udp_err_lk);
  while (g_udp_err_cnt > 0)
    {
      evs[n++] = g_udp_err_ev[g_udp_err_hd];
      g_udp_err_hd = (g_udp_err_hd + 1) % UDP_ERR_EV_CAP;
      g_udp_err_cnt--;
    }
  pthread_mutex_unlock (&g_udp_err_lk);
  for (uint32_t i = 0; i < n; i++)
    {
      if (evs[i].is_unr)
        rt_unr_hnd (rt, evs[i].ip, evs[i].port, ts);
      else
        rt_emsg_hnd (rt, evs[i].ip, evs[i].port, evs[i].plen, ts);
    }
}

void
on_udp_emsg (const uint8_t dst_ip[16], uint16_t dst_port, size_t atmpt_plen)
{
  udp_err_ev_push (dst_ip, dst_port, atmpt_plen, false);
}

void
on_udp_unr (const uint8_t dst_ip[16], uint16_t dst_port)
{
  udp_err_ev_push (dst_ip, dst_port, 0, true);
}

void
udp_ep_upd (int epfd, int udp_fd, bool w_want, bool *w_watch)
{
  if (!w_watch)
    return;
  if (*w_watch == w_want)
    return;
  struct epoll_event ev;
  ev.events = EPOLLIN | (w_want ? EPOLLOUT : 0);
  ev.data.u64 = ID_UDP;
  if (epoll_ctl (epfd, EPOLL_CTL_MOD, udp_fd, &ev) == 0)
    {
      *w_watch = w_want;
    }
}

static void
tap_tx_ep_upd (int epfd, int tap_fd, bool tap_inline, bool *w_watch)
{
  bool want = tap_tx_pending ();
  if (!w_watch || *w_watch == want)
    return;
  struct epoll_event ev;
  ev.events = want ? EPOLLOUT : 0;
  ev.data.u64 = tap_inline ? ID_TAP : ID_TAP_TX;
  int op = tap_inline ? EPOLL_CTL_MOD : (want ? EPOLL_CTL_ADD : EPOLL_CTL_DEL);
  if (tap_inline)
    ev.events |= EPOLLIN;
  if (epoll_ctl (epfd, op, tap_fd, want || tap_inline ? &ev : NULL) == 0)
    *w_watch = want;
  else if (op != EPOLL_CTL_DEL)
    perror ("main: update tap write watch failed");
}

#define TAP_FP_TTL_MS 200ULL

static void tap_note_tx (int note_fd);
static void tap_note_rx (int note_fd);
static void tap_pipe_stop_wake (TapPipe *tap_pipe);
static void *tap_loop (void *arg);
static bool ctrl_pkt_is (uint8_t pkt_type);
static bool tap_tx_use_tcp (const Rt *rt, const Cfg *cfg,
                            const uint8_t ip[16], uint16_t port);
static void *buf_alloc_align (size_t align, size_t size);
typedef struct LoopRxCtx
{
  int tap_fd;
  Udp *udp;
  Cry *cry_ctx;
  Rt *rt;
  const Cfg *cfg;
  uint64_t sid;
  PPool *pool;
  Adv *adv;
  Adm *adm;
  uint8_t id_mac[6];
  bool has_id;
  bool direct;
  bool zc_ok;
} LoopRxCtx;
static bool on_tcp_frame (const uint8_t *frame, size_t len, const TpSrc *src,
                          void *arg);

static int
cpu_aff_collect (int *cpu_arr, int cpu_cap)
{
  cpu_set_t set;
  CPU_ZERO (&set);
  if (sched_getaffinity (0, sizeof (set), &set) != 0)
    {
      long cpu_cnt = sysconf (_SC_NPROCESSORS_ONLN);
      if (cpu_cnt <= 0)
        return 1;
      int cnt = (cpu_cnt < CPU_SETSIZE) ? (int)cpu_cnt : CPU_SETSIZE;
      if (cpu_arr && cpu_cap > 0)
        {
          int wr_cnt = cnt < cpu_cap ? cnt : cpu_cap;
          for (int i = 0; i < wr_cnt; i++)
            cpu_arr[i] = i;
        }
      return cnt;
    }
  int cnt = 0;
  for (int i = 0; i < CPU_SETSIZE; i++)
    {
      if (CPU_ISSET (i, &set))
        {
          if (cpu_arr && cnt < cpu_cap)
            cpu_arr[cnt] = i;
          cnt++;
        }
    }
  return cnt > 0 ? cnt : 1;
}

static int
cpu_aff_avail_cnt (void)
{
  return cpu_aff_collect (NULL, 0);
}

int
tap_pipe_init (TapPipe *tap_pipe, int tap_fd, Udp *udp, Cry *cry_ctx,
               uint64_t sid)
{
  if (!tap_pipe || tap_fd < 0 || !udp || !cry_ctx)
    return -1;
  memset (tap_pipe, 0, sizeof (*tap_pipe));
  rt_init (&tap_pipe->rt);
  tap_pipe->tap_fd = tap_fd;
  tap_pipe->note_fd = -1;
  tap_pipe->wake_fd = -1;
  tap_pipe->stop_fd = -1;
  tap_pipe->note_fd = eventfd (0, EFD_NONBLOCK | EFD_CLOEXEC);
  tap_pipe->wake_fd = eventfd (0, EFD_NONBLOCK | EFD_CLOEXEC);
  tap_pipe->stop_fd = eventfd (0, EFD_NONBLOCK | EFD_CLOEXEC);
  tap_pipe->udp = udp;
  tap_pipe->cry_ctx = cry_ctx;
  tap_pipe->sid = sid;
  atomic_init (&tap_pipe->stop_req, false);
  if (tap_pipe->note_fd < 0 || tap_pipe->wake_fd < 0
      || tap_pipe->stop_fd < 0)
    {
      tap_pipe_free (tap_pipe);
      return -1;
    }
  if (pthread_rwlock_init (&tap_pipe->snap_lk, NULL) != 0)
    {
      tap_pipe_free (tap_pipe);
      return -1;
    }
  tap_pipe->snap_lk_init = true;
  return 0;
}

int
tap_pipe_note_fd_get (const TapPipe *tap_pipe)
{
  return tap_pipe ? tap_pipe->note_fd : -1;
}

static void
tap_pipe_kick (TapPipe *tap_pipe)
{
  uint64_t one = 1;
  if (tap_pipe && tap_pipe->wake_fd >= 0)
    (void)write (tap_pipe->wake_fd, &one, sizeof (one));
}

static TapPipe *g_tap_pipe_drn;

static void
on_udp_drn (void)
{
  tap_pipe_kick (g_tap_pipe_drn);
}

void
tap_pipe_note_hnd (TapPipe *tap_pipe)
{
  if (!tap_pipe)
    return;
  tap_note_rx (tap_pipe->note_fd);
  if (udp_w_hnd (tap_pipe->udp) > 0)
    tap_pipe_kick (tap_pipe);
}

void
tap_pipe_sync (TapPipe *tap_pipe, const Rt *rt, const Cfg *cfg, uint64_t now)
{
  if (!tap_pipe || !rt || !cfg)
    return;
  pthread_rwlock_wrlock (&tap_pipe->snap_lk);
  if (rt_cpy (&tap_pipe->rt, rt) == 0)
    {
      Cfg new_cfg;
      if (cfg_cpy (&new_cfg, cfg) == 0)
        {
          cfg_free (&tap_pipe->cfg);
          tap_pipe->cfg = new_cfg;
        }
      else
        {
          fprintf (stderr, "main: tap snapshot config refresh failed\n");
        }
    }
  else
    {
      fprintf (stderr, "main: tap snapshot refresh failed\n");
    }
  pthread_rwlock_unlock (&tap_pipe->snap_lk);
}

#define NM_THREAD_STACK_SZ (1024 * 1024)

static int
nm_thread_start (pthread_t *tid, void *(*fn) (void *), void *arg)
{
  pthread_attr_t at;
  if (pthread_attr_init (&at) != 0)
    return -1;
  (void)pthread_attr_setstacksize (&at, NM_THREAD_STACK_SZ);
  int rc = pthread_create (tid, &at, fn, arg);
  pthread_attr_destroy (&at);
  return rc == 0 ? 0 : -1;
}

int
tap_pipe_start (TapPipe *tap_pipe)
{
  if (!tap_pipe)
    return -1;
  if (nm_thread_start (&tap_pipe->tid, tap_loop, tap_pipe) != 0)
    return -1;
  tap_pipe->tid_on = true;
  return 0;
}

static void
tap_note_tx (int note_fd)
{
  uint64_t one = 1;
  if (note_fd >= 0)
    (void)write (note_fd, &one, sizeof (one));
}

static void
tap_note_rx (int note_fd)
{
  uint64_t val;
  while (note_fd >= 0 && read (note_fd, &val, sizeof (val)) > 0)
    {
    }
}

static void
tap_pipe_stop_wake (TapPipe *tap_pipe)
{
  uint64_t one = 1;
  if (!tap_pipe)
    return;
  if (tap_pipe->stop_fd >= 0)
    (void)write (tap_pipe->stop_fd, &one, sizeof (one));
  tap_note_tx (tap_pipe->note_fd);
}

void
tap_pipe_stop (TapPipe *tap_pipe)
{
  if (!tap_pipe)
    return;
  atomic_store_explicit (&tap_pipe->stop_req, true, memory_order_release);
  tap_pipe_stop_wake (tap_pipe);
  tap_pipe_kick (tap_pipe);
}

void
tap_pipe_join (TapPipe *tap_pipe)
{
  if (!tap_pipe || !tap_pipe->tid_on)
    return;
  pthread_join (tap_pipe->tid, NULL);
  tap_pipe->tid_on = false;
}

void
tap_pipe_free (TapPipe *tap_pipe)
{
  if (!tap_pipe)
    return;
  tap_pipe_stop (tap_pipe);
  tap_pipe_join (tap_pipe);
  rt_free (&tap_pipe->rt);
  cfg_free (&tap_pipe->cfg);
  if (tap_pipe->snap_lk_init)
    {
      pthread_rwlock_destroy (&tap_pipe->snap_lk);
      tap_pipe->snap_lk_init = false;
    }
  if (tap_pipe->stop_fd >= 0)
    {
      close (tap_pipe->stop_fd);
      tap_pipe->stop_fd = -1;
    }
  if (tap_pipe->wake_fd >= 0)
    {
      close (tap_pipe->wake_fd);
      tap_pipe->wake_fd = -1;
    }
  if (tap_pipe->note_fd >= 0)
    {
      close (tap_pipe->note_fd);
      tap_pipe->note_fd = -1;
    }
}

static void *
tap_loop (void *arg)
{
  TapPipe *tap_pipe = arg;
  struct pollfd pfd_arr[3];
  memset (pfd_arr, 0, sizeof (pfd_arr));
  pfd_arr[0].fd = tap_pipe->tap_fd;
  pfd_arr[0].events = POLLIN;
  pfd_arr[1].fd = tap_pipe->wake_fd;
  pfd_arr[1].events = POLLIN;
  pfd_arr[2].fd = tap_pipe->stop_fd;
  pfd_arr[2].events = POLLIN;
  for (;;)
    {
      pfd_arr[0].events = udp_w_want (tap_pipe->udp) ? 0 : POLLIN;
      int rc = poll (pfd_arr, 3, -1);
      if (rc < 0)
        {
          if (errno == EINTR)
            continue;
          break;
        }
      if (atomic_load_explicit (&tap_pipe->stop_req, memory_order_acquire))
        break;
      if ((pfd_arr[1].revents & POLLIN) != 0)
        tap_note_rx (tap_pipe->wake_fd);
      if ((pfd_arr[0].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0)
        break;
      if ((pfd_arr[0].revents & POLLIN) == 0)
        continue;
      pthread_rwlock_rdlock (&tap_pipe->snap_lk);
      tp_batch_begin ();
      on_tap (tap_pipe->tap_fd, tap_pipe->udp, tap_pipe->cry_ctx,
              &tap_pipe->rt, &tap_pipe->cfg, tap_pipe->sid, sys_ts ());
      tp_batch_end ();
      pthread_rwlock_unlock (&tap_pipe->snap_lk);
      if (udp_w_want (tap_pipe->udp))
        tap_note_tx (tap_pipe->note_fd);
    }
  return NULL;
}

static bool mac_is_z (const uint8_t mac[6]);

static _Atomic uint64_t g_pulse_none_cnt;
static _Atomic uint64_t g_fwd_noroute_cnt;
static _Atomic uint64_t g_fwd_drop_cnt;
static _Atomic uint64_t g_tap_drop_cnt;

#define PRB_KICK_MAX 16
static pthread_mutex_t g_kick_lk = PTHREAD_MUTEX_INITIALIZER;
static uint8_t g_kick_mac[PRB_KICK_MAX][6];
static int g_kick_cnt;

void
fwd_drop_note (void)
{
  atomic_fetch_add_explicit (&g_fwd_drop_cnt, 1, memory_order_relaxed);
}

void
fwd_noroute_note (const uint8_t dest_mac[6])
{
  atomic_fetch_add_explicit (&g_fwd_noroute_cnt, 1, memory_order_relaxed);
  if (!dest_mac || mac_is_z (dest_mac))
    return;
  pthread_mutex_lock (&g_kick_lk);
  bool dup = false;
  for (int i = 0; i < g_kick_cnt; i++)
    {
      if (memcmp (g_kick_mac[i], dest_mac, 6) == 0)
        {
          dup = true;
          break;
        }
    }
  if (!dup && g_kick_cnt < PRB_KICK_MAX)
    {
      memcpy (g_kick_mac[g_kick_cnt], dest_mac, 6);
      g_kick_cnt++;
    }
  pthread_mutex_unlock (&g_kick_lk);
}
static bool is_ip_loopback (const uint8_t ip[16]);
static void pulse_tx (Udp *udp, Cry *cry_ctx, Rt *rt, const Cfg *cfg, Re *re,
                      uint64_t ts, uint64_t sid, bool may_rel);

typedef struct
{
  PktHdr hdr;
  uint8_t *pt;
  size_t pt_len;
  int dec_res;
  bool used_psk;
  uint8_t peer_mac[6];
  bool has_peer_mac;
  bool want_ckie;
  uint8_t drop_why;
  uint8_t drop_rsn;
  bool rp_known;
  int aead_fail;
  const uint8_t *sig;
  uint8_t ckie_pl[IBS_CKIE_PL_SZ];
} UdpDecRes;

#define DROP_WHY_IBS 1
#define DROP_WHY_RP 2
#define DROP_WHY_AEAD 3

static void
aead_drop_note (Rt *rt, int fail)
{
  rt->aead_drop_cnt++;
  if (fail == PKT_DEC_FAIL_AUTH)
    rt->aead_au_drop_cnt++;
  else if (fail == PKT_DEC_FAIL_PRE)
    rt->aead_pr_drop_cnt++;
  else
    rt->aead_un_drop_cnt++;
}

static bool
psk_dec_ok (bool used_psk, bool is_loopback, uint8_t pkt_type)
{
  if (!used_psk || is_loopback)
    return true;
  return pkt_type == PT_PING || pkt_type == PT_PONG;
}

static void
udp_dec_run (Cry *cry_ctx, const Rt *rt, UdpRxPkt pkt_arr[], UdpDecRes res_arr[],
             int pkt_cnt, uint64_t now)
{
  CryKey rx_key;
  memset (&rx_key, 0, sizeof (rx_key));
  int grp_rc[BATCH_MAX];
  bool grp_done[BATCH_MAX] = { false };
  PktHdr grp_hdr[BATCH_MAX];
  uint8_t *grp_pt[BATCH_MAX];
  size_t grp_pt_len[BATCH_MAX];
  for (int i = 0; i < pkt_cnt; i++)
    {
      uint8_t *raw = pkt_arr[i].data;
      size_t raw_len = pkt_arr[i].data_len;
      bool is_loopback = is_ip_loopback (pkt_arr[i].src_ip);
      res_arr[i].want_ckie = false;
      res_arr[i].sig = NULL;
      res_arr[i].dec_res = -1;
      res_arr[i].drop_why = 0;
      res_arr[i].drop_rsn = 0;
      res_arr[i].rp_known = false;
      res_arr[i].aead_fail = 0;
      res_arr[i].has_peer_mac = false;
      uint8_t raw_hdr_type = 0;
      if (cry_ctx->auth_ibs && raw_len >= PKT_CH_SZ)
        raw_hdr_type = (uint8_t)(raw[0] & PKT_TF_TYPE_MASK);
      bool sid_live = cry_ctx->auth_ibs
                      && (raw_hdr_type == PT_IBS_PING
                          || raw_hdr_type == PT_IBS_PONG
                          || raw_hdr_type == PT_IBS_CKIE)
                      && raw_len >= CRY_NONCE_SID_SZ
                      && cry_rx_sid_known (cry_ctx, raw);
      bool is_ibs = cry_ctx->auth_ibs && !sid_live
                    && raw_len >= PKT_CH_SZ + IBS_SIG_SZ;
      if (cry_ctx->auth_ibs && !sid_live && raw_hdr_type == PT_IBS_CKIE
          && raw_len == PKT_CH_SZ + IBS_CKIE_PL_SZ)
        {
          res_arr[i].hdr.pkt_type = PT_IBS_CKIE;
          res_arr[i].hdr.rel_f = 0;
          res_arr[i].hdr.hop_c = 32;
          res_arr[i].pt = raw + PKT_CH_SZ;
          res_arr[i].pt_len = IBS_CKIE_PL_SZ;
          res_arr[i].dec_res = 0;
          res_arr[i].used_psk = false;
          res_arr[i].has_peer_mac = false;
          continue;
        }
      if (is_ibs && (raw_hdr_type == PT_IBS_PING
                     || raw_hdr_type == PT_IBS_PONG))
        {
          size_t pl_sz = (raw_hdr_type == PT_IBS_PING) ? IBS_PING_PL_SZ
                                                       : IBS_PONG_PL_SZ;
          if (raw_len >= PKT_CH_SZ + pl_sz + IBS_SIG_SZ)
            {
              const uint8_t *pl = raw + PKT_CH_SZ;
              const uint8_t *peer_mac = pl + 16;
              const uint8_t *sig = raw + PKT_CH_SZ + pl_sz;
              memcpy (res_arr[i].peer_mac, peer_mac, 6);
              res_arr[i].has_peer_mac = MAC_IS_VAL (peer_mac);
              res_arr[i].sig = sig;
              {
                res_arr[i].hdr.pkt_type = (raw_hdr_type == PT_IBS_PING)
                                              ? PT_PING
                                              : PT_PONG;
                res_arr[i].hdr.rel_f = 0;
                res_arr[i].hdr.hop_c = 32;
                res_arr[i].pt = raw + PKT_CH_SZ;
                res_arr[i].pt_len = pl_sz;
                res_arr[i].dec_res = 0;
                res_arr[i].used_psk = false;
                memcpy (res_arr[i].peer_mac, peer_mac, 6);
                res_arr[i].has_peer_mac = MAC_IS_VAL (peer_mac);
              }
            }
          if (res_arr[i].dec_res == 0)
            continue;
          res_arr[i].dec_res = -1;
          if (!res_arr[i].want_ckie)
            res_arr[i].drop_why = DROP_WHY_IBS;
          continue;
        }
      if (rx_key.is_val && !grp_done[i] && i + 3 < pkt_cnt)
        {
          bool grp_ok = true;
          for (int j = i; j < i + 4 && grp_ok; j++)
            {
              uint8_t *graw = pkt_arr[j].data;
              size_t graw_len = pkt_arr[j].data_len;
              uint8_t gtype = 0;
              if (cry_ctx->auth_ibs && graw_len >= PKT_CH_SZ)
                gtype = (uint8_t)(graw[0] & PKT_TF_TYPE_MASK);
              bool gsid_live = cry_ctx->auth_ibs
                               && (gtype == PT_IBS_PING
                                   || gtype == PT_IBS_PONG
                                   || gtype == PT_IBS_CKIE)
                               && graw_len >= CRY_NONCE_SID_SZ
                               && cry_rx_sid_known (cry_ctx, graw);
              grp_ok = graw_len >= PKT_HDR_SZ
                       && !is_ip_loopback (pkt_arr[j].src_ip)
                       && rx_rp_chk (graw, now)
                       && !(cry_ctx->auth_ibs && !gsid_live
                            && (gtype == PT_IBS_PING
                                || gtype == PT_IBS_PONG
                                || gtype == PT_IBS_CKIE));
            }
          if (grp_ok)
            {
              uint8_t *graw[4];
              size_t graw_len[4];
              for (int j = 0; j < 4; j++)
                {
                  graw[j] = pkt_arr[i + j].data;
                  graw_len[j] = pkt_arr[i + j].data_len;
                  grp_done[i + j] = true;
                }
              pkt_dec_key4 (&rx_key, graw, graw_len, grp_hdr + i,
                            grp_pt + i, grp_pt_len + i, grp_rc + i);
            }
        }
      bool rp_fail = raw_len >= PKT_HDR_SZ && !is_loopback
                     && !rx_rp_chk (raw, now);
      if (raw_len < PKT_HDR_SZ || rp_fail)
        {
          res_arr[i].dec_res = -1;
          if (rp_fail)
            {
              res_arr[i].drop_why = DROP_WHY_RP;
              res_arr[i].rp_known = true;
            }
          continue;
        }
      res_arr[i].used_psk = false;
      memset (res_arr[i].peer_mac, 0, 6);
      res_arr[i].has_peer_mac = false;
      if (grp_done[i] && grp_rc[i] == 0)
        {
          res_arr[i].dec_res = 0;
          res_arr[i].hdr = grp_hdr[i];
          res_arr[i].pt = grp_pt[i];
          res_arr[i].pt_len = grp_pt_len[i];
          memcpy (res_arr[i].peer_mac, rx_key.mac, 6);
        }
      else if (rx_key.is_val
          && pkt_dec_key (&rx_key, pkt_arr[i].data, pkt_arr[i].data_len,
                          &res_arr[i].hdr, &res_arr[i].pt,
                          &res_arr[i].pt_len)
                 == 0)
        {
          res_arr[i].dec_res = 0;
          memcpy (res_arr[i].peer_mac, rx_key.mac, 6);
        }
      else
        {
          uint8_t src_mac[6];
          bool has_src_mac = rt_ep_peer_mac (rt, pkt_arr[i].src_ip,
                                             pkt_arr[i].src_port, src_mac);
          res_arr[i].dec_res
              = pkt_dec_from (cry_ctx, has_src_mac ? src_mac : NULL,
                              pkt_arr[i].data, pkt_arr[i].data_len, NULL, 0,
                              &res_arr[i].hdr, &res_arr[i].pt,
                              &res_arr[i].pt_len, &res_arr[i].used_psk,
                              res_arr[i].peer_mac, &res_arr[i].aead_fail);
          if (res_arr[i].dec_res == 0 && !res_arr[i].used_psk)
            (void)cry_rx_key_get (cry_ctx, res_arr[i].peer_mac,
                                  pkt_arr[i].data, &rx_key);
        }
      if (res_arr[i].dec_res != 0)
        {
          res_arr[i].drop_why = DROP_WHY_AEAD;
          continue;
        }
      res_arr[i].has_peer_mac = MAC_IS_VAL (res_arr[i].peer_mac);
      if (!psk_dec_ok (res_arr[i].used_psk, is_loopback,
                       res_arr[i].hdr.pkt_type))
        {
          res_arr[i].dec_res = -1;
          continue;
        }
      bool bypass_replay
          = is_loopback && res_arr[i].hdr.pkt_type == PT_STAT_REQ;
      bool rp_kn = false;
      if (!bypass_replay && !rx_rp_cmt (raw, &rp_kn, now))
        {
          res_arr[i].dec_res = -1;
          res_arr[i].drop_why = DROP_WHY_RP;
          res_arr[i].rp_known = rp_kn;
          continue;
        }
    }
  cry_key_clr (&rx_key);
}

static bool
p_is_me (const Rt *rt, const uint8_t our_mac[6], const uint8_t ip[16],
         uint16_t port)
{
  for (uint32_t i = 0; i < rt->cnt; i++)
    {
      const Re *re = &rt->re_arr[i];
      if (memcmp (re->mac, our_mac, 6) != 0)
        continue;
      if (re->r2d != 0)
        continue;
      if (memcmp (re->ep_ip, ip, 16) != 0)
        continue;
      if (re->ep_port != port)
        continue;
      return true;
    }
  return false;
}

static bool
is_ip_loopback (const uint8_t ip[16])
{
  if (!ip)
    return false;
  if (ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] == 0 && ip[4] == 0
      && ip[5] == 0 && ip[6] == 0 && ip[7] == 0 && ip[8] == 0 && ip[9] == 0
      && ip[10] == 0xff && ip[11] == 0xff && ip[12] == 127)
    return true;
  for (int i = 0; i < 15; i++)
    {
      if (ip[i] != 0)
        return false;
    }
  return ip[15] == 1;
}

static bool
mac_is_z (const uint8_t mac[6])
{
  static const uint8_t z_mac[6] = { 0 };
  return memcmp (mac, z_mac, 6) == 0;
}

static Re *
rt_re_fnd (Rt *rt, const uint8_t mac[6])
{
  if (!rt || !mac)
    return NULL;
  Re *best = NULL;
  for (uint32_t i = 0; i < rt->cnt; i++)
    {
      Re *re = &rt->re_arr[i];
      if (re->r2d != 0)
        continue;
      if (memcmp (re->mac, mac, 6) != 0)
        continue;
      if (re->state == RT_DED || re->ep_port == 0)
        continue;
      if (re->state == RT_ACT)
        return re;
      if (!best)
        best = re;
    }
  return best;
}

static bool
ctrl_send (Udp *udp, const Rt *rt, const Cfg *cfg, const TpSrc *tp_src,
           const uint8_t dst_ip[16], uint16_t dst_port, const uint8_t *buf,
           size_t len)
{
  if (tp_src && tp_src->is_tcp && tp_src->tcp_fd >= 0)
    return tp_send_fd (tp_src->tcp_fd, buf, len);
  if (!udp || !rt || !cfg || !dst_ip || dst_port == 0 || !buf || len == 0)
    return false;
  return tp_send_ctrl (udp, rt, cfg, dst_ip, dst_port, buf, len);
}

static void
ctrl_tx_mark (Rt *rt, uint64_t *cnt, size_t len, const uint8_t dst_ip[16],
              uint16_t dst_port, uint64_t ts)
{
  if (!rt)
    return;
  if (cnt)
    (*cnt)++;
  rt->ctrl_tx_b += (uint64_t)len;
  if (dst_ip && dst_port != 0)
    rt_tx_ack (rt, dst_ip, dst_port, ts);
}

static void
pl_u64_wr (uint8_t *dst, uint64_t v)
{
  dst[0] = (uint8_t)(v >> 56);
  dst[1] = (uint8_t)(v >> 48);
  dst[2] = (uint8_t)(v >> 40);
  dst[3] = (uint8_t)(v >> 32);
  dst[4] = (uint8_t)(v >> 24);
  dst[5] = (uint8_t)(v >> 16);
  dst[6] = (uint8_t)(v >> 8);
  dst[7] = (uint8_t)(v);
}

static void
pl_u16_wr (uint8_t *dst, uint16_t v)
{
  dst[0] = (uint8_t)(v >> 8);
  dst[1] = (uint8_t)(v);
}

static void
pulse_tx (Udp *udp, Cry *cry_ctx, Rt *rt, const Cfg *cfg, Re *re, uint64_t ts,
          uint64_t sid, bool may_rel)
{
  if (!udp || !cry_ctx || !rt || !cfg || !re)
    return;
  bool use_tcp = tap_tx_use_tcp (rt, cfg, re->ep_ip, re->ep_port);
  if (!mac_is_z (re->mac) && may_rel && cfg->p2p)
    {
      RtDec rd = rt_sel (rt, re->mac, true);
      if (rd.type == RT_REL
          && !tap_tx_use_tcp (rt, cfg, rd.rel.relay_ip, rd.rel.relay_port))
        {
          uint64_t intv = (re->state == RT_ACT && re->rt_m < RT_F_INF)
                              ? RT_KA_TMO
                              : (RT_KA_TMO / 4);
          if (re->hp_ts != 0 && ts >= re->hp_ts && (ts - re->hp_ts) < intv)
            return;
          uint8_t hp_buf[UDP_PL_MAX];
          size_t hp_len = 0;
          hp_bld (cry_ctx, cfg->mac, re->mac, rd.rel.relay_mac, hp_buf,
                  &hp_len);
          if (tp_send_ctrl (udp, rt, cfg, rd.rel.relay_ip, rd.rel.relay_port,
                            hp_buf, hp_len))
            {
              ctrl_tx_mark (rt, &rt->hp_tx_cnt, hp_len, rd.rel.relay_ip,
                            rd.rel.relay_port, ts);
              re->hp_ts = ts;
            }
          else if (tp_pick_none (rt, cfg, rd.rel.relay_ip,
                                  rd.rel.relay_port))
            atomic_fetch_add_explicit (&g_pulse_none_cnt, 1,
                                       memory_order_relaxed);
        }
    }
  if (!use_tcp && re->r2d == 0 && re->is_static && re->ep_port != 0)
    (void)tp_probe (rt, cfg, re->ep_ip, re->ep_port);
  if (use_tcp)
    {
      (void)tp_probe (rt, cfg, re->ep_ip, re->ep_port);
      uint64_t p_ts = sys_ts ();
      uint64_t w_ts = wall_ts ();
      bool ae_ok = false;
      uint8_t ae_ckie[IBS_CKIE_SZ];
      bool ae_ckie_ok = false;
      uint64_t p_tok = 0;
      bool tok_reuse = false;
      if (cry_ctx->auth_ibs)
        {
          Adm *adm = adm_glob ();
          adm_lock (adm);
          AdmEnt *ae = adm_fnd (adm, re->mac);
          if (ae)
            {
              ae_ok = true;
              p_tok = adm_tok_next (ae, p_ts, w_ts);
              re->prb_tok = ae->tok_cur;
              re->prb_tok_prv = ae->tok_prv;
              re->prb_ts = ae->tok_ts;
              re->prb_wts = ae->tok_wts;
              if (ae->ckie_in_ok
                  && memcmp (re->ep_ip, ae->ckie_src_ip, 16) == 0
                  && re->ep_port == ae->ckie_src_port)
                {
                  memcpy (ae_ckie, ae->ckie_in, IBS_CKIE_SZ);
                  ae_ckie_ok = true;
                }
            }
          adm_unlock (adm);
        }
      if (!ae_ok)
        {
          tok_reuse = re->prb_tok != 0 && re->prb_ts != 0
                      && p_ts >= re->prb_ts
                      && (p_ts - re->prb_ts) < RT_PRB_TMO;
          p_tok = tok_reuse ? re->prb_tok
                            : (((uint64_t)u32_rnd () << 32)
                               | (uint64_t)u32_rnd ());
        }
      uint8_t p_buf[UDP_PL_MAX];
      size_t p_len = 0;
      if (cry_ctx->auth_ibs)
        {
          if (!mac_is_z (re->mac))
            {
              uint8_t pl[PING_PL_SZ];
              pl_u64_wr (pl, w_ts);
              pl_u64_wr (pl + 8, sid);
              memcpy (pl + 16, cfg->mac, 6);
              pl_u16_wr (pl + 22, cfg->port);
              pl_u64_wr (pl + 24, p_tok);
              uint8_t phdr[PKT_CH_SZ];
              hdr_bld (PT_PING, 0, 32, phdr);
              pkt_enc_to (cry_ctx, re->mac, phdr, pl, sizeof (pl), p_buf,
                          &p_len);
            }
        }
      else
        ping_bld (cry_ctx, cfg->mac, cfg->port, w_ts, sid, p_tok, p_buf,
                  &p_len);
      if (p_len > 0
          && tp_send_ctrl (udp, rt, cfg, re->ep_ip, re->ep_port, p_buf,
                           p_len))
        {
          ctrl_tx_mark (rt, &rt->ping_tx_cnt, p_len, re->ep_ip, re->ep_port,
                        ts);
          if (!ae_ok)
            {
              re->prb_ts = p_ts;
              re->prb_wts = w_ts;
              if (!tok_reuse)
                {
                  if (re->prb_tok != 0)
                    re->prb_tok_prv = re->prb_tok;
                  re->prb_tok = p_tok;
                }
            }
          rt_prb_tx_note (re, ts);
        }
      else if (tp_pick_none (rt, cfg, re->ep_ip, re->ep_port))
        atomic_fetch_add_explicit (&g_pulse_none_cnt, 1,
                                   memory_order_relaxed);
      if (may_rel && p_len > 0 && !mac_is_z (re->mac)
          && tp_mask_has (cfg->tp_mask, TP_PROTO_UDP))
        {
          uint8_t u_buf[UDP_PL_MAX];
          size_t u_len = 0;
          const uint8_t *u_ckie = ae_ckie_ok ? ae_ckie : NULL;
          if (cry_ctx->auth_ibs)
            ibs_ping_bld (cry_ctx, cfg->mac, cfg->port, w_ts, sid, p_tok,
                          u_ckie, u_buf, &u_len);
          else
            ping_bld (cry_ctx, cfg->mac, cfg->port, w_ts, sid, p_tok, u_buf,
                      &u_len);
          if (u_len > 0
              && udp_tx (udp, re->ep_ip, re->ep_port, u_buf, u_len) == 1
              && u_ckie)
            {
              Adm *adm = adm_glob ();
              adm_lock (adm);
              AdmEnt *ae = adm_fnd (adm, re->mac);
              if (ae && ae->ckie_in_ok
                  && memcmp (ae->ckie_in, ae_ckie, IBS_CKIE_SZ) == 0
                  && memcmp (re->ep_ip, ae->ckie_src_ip, 16) == 0
                  && re->ep_port == ae->ckie_src_port)
                ae->ckie_in_ok = false;
              adm_unlock (adm);
            }
        }
      return;
    }
  uint8_t p_buf[UDP_PL_MAX];
  size_t p_len = 0;
  uint64_t p_ts = sys_ts ();
  uint64_t w_ts = wall_ts ();
  bool ae_ok = false;
  uint8_t ae_ckie[IBS_CKIE_SZ];
  bool ckie_arm = false;
  const uint8_t *ckie_ptr = NULL;
  uint64_t p_tok = 0;
  bool tok_reuse = false;
  if (cry_ctx->auth_ibs)
    {
      Adm *adm = adm_glob ();
      adm_lock (adm);
      AdmEnt *ae = adm_fnd (adm, re->mac);
      if (ae)
        {
          ae_ok = true;
          p_tok = adm_tok_next (ae, p_ts, w_ts);
          re->prb_tok = ae->tok_cur;
          re->prb_tok_prv = ae->tok_prv;
          re->prb_ts = ae->tok_ts;
          re->prb_wts = ae->tok_wts;
          if (ae->ckie_in_ok
              && memcmp (re->ep_ip, ae->ckie_src_ip, 16) == 0
              && re->ep_port == ae->ckie_src_port)
            {
              memcpy (ae_ckie, ae->ckie_in, IBS_CKIE_SZ);
              ckie_arm = true;
              ckie_ptr = ae_ckie;
            }
        }
      adm_unlock (adm);
    }
  if (!ae_ok)
    {
      ckie_arm = cry_ctx->auth_ibs && re->ibs_ckie_ok;
      ckie_ptr = re->ibs_ckie;
      tok_reuse = re->prb_tok != 0 && re->prb_ts != 0 && p_ts >= re->prb_ts
                  && (p_ts - re->prb_ts) < RT_PRB_TMO;
      p_tok = tok_reuse ? re->prb_tok
                        : (((uint64_t)u32_rnd () << 32)
                           | (uint64_t)u32_rnd ());
    }
  if (cry_ctx->auth_ibs)
    ibs_ping_bld (cry_ctx, cfg->mac, cfg->port, w_ts, sid, p_tok,
                  ckie_arm ? ckie_ptr : NULL, p_buf, &p_len);
  else
    ping_bld (cry_ctx, cfg->mac, cfg->port, w_ts, sid, p_tok, p_buf, &p_len);
  if (tp_send_ctrl (udp, rt, cfg, re->ep_ip, re->ep_port, p_buf, p_len))
    {
      ctrl_tx_mark (rt, &rt->ping_tx_cnt, p_len, re->ep_ip, re->ep_port, ts);
      if (!ae_ok)
        {
          re->prb_ts = p_ts;
          re->prb_wts = w_ts;
          if (!tok_reuse)
            {
              if (re->prb_tok != 0)
                re->prb_tok_prv = re->prb_tok;
              re->prb_tok = p_tok;
            }
          if (ckie_arm)
            re->ibs_ckie_ok = false;
        }
      else if (ckie_arm)
        {
          Adm *adm = adm_glob ();
          adm_lock (adm);
          AdmEnt *ae = adm_fnd (adm, re->mac);
          if (ae && ae->ckie_in_ok
              && memcmp (ae->ckie_in, ae_ckie, IBS_CKIE_SZ) == 0)
            ae->ckie_in_ok = false;
          adm_unlock (adm);
        }
      if (!ckie_arm)
        rt_prb_tx_note (re, ts);
    }
  else if (tp_pick_none (rt, cfg, re->ep_ip, re->ep_port))
    atomic_fetch_add_explicit (&g_pulse_none_cnt, 1, memory_order_relaxed);
}

static void
prb_kick_drn (Udp *udp, Cry *cry_ctx, Rt *rt, const Cfg *cfg, uint64_t sid,
              uint64_t ts)
{
  uint8_t pend[PRB_KICK_MAX][6];
  pthread_mutex_lock (&g_kick_lk);
  int n = g_kick_cnt;
  if (n > 0)
    memcpy (pend, g_kick_mac, (size_t)n * 6U);
  g_kick_cnt = 0;
  pthread_mutex_unlock (&g_kick_lk);
  for (int i = 0; i < n; i++)
    {
      Re *re = rt_re_fnd (rt, pend[i]);
      if (!re)
        {
          for (uint32_t k = 0; k < rt->cnt; k++)
            {
              Re *ue = &rt->re_arr[k];
              if (ue->r2d != 0 || !mac_is_z (ue->mac) || ue->ep_port == 0)
                continue;
              if (ue->state == RT_DED)
                continue;
              if (!cfg->p2p && !ue->is_static)
                continue;
              pulse_tx (udp, cry_ctx, rt, cfg, ue, ts, sid, true);
            }
          continue;
        }
      if (re->r2d != 0)
        continue;
      if (memcmp (re->mac, cfg->mac, 6) == 0)
        continue;
      if (!cfg->p2p && !re->is_static)
        continue;
      if (re->state != RT_PND && re->rt_m < RT_F_INF)
        continue;
      pulse_tx (udp, cry_ctx, rt, cfg, re, ts, sid, true);
    }
}

static struct termios g_tty_old;
static bool g_tty_sav = false;

static void
tty_rst (void)
{
  if (!g_tty_sav)
    return;
  tcsetattr (STDIN_FILENO, TCSANOW, &g_tty_old);
  g_tty_sav = false;
}

void
tty_raw (void)
{
  if (!isatty (STDIN_FILENO))
    return;
  struct termios t;
  if (tcgetattr (STDIN_FILENO, &g_tty_old) != 0)
    return;
  g_tty_sav = true;
  atexit (tty_rst);
  t = g_tty_old;
  t.c_lflag &= ~(ICANON | ECHO);
  t.c_cc[VMIN] = 0;
  t.c_cc[VTIME] = 0;
  tcsetattr (STDIN_FILENO, TCSANOW, &t);
}

static bool
loss_pct_compose (uint32_t lhs_pct, uint32_t rhs_pct, uint32_t *out_pct)
{
  if (!out_pct || lhs_pct > 100 || rhs_pct > 100)
    return false;
  uint32_t keep_pct = (uint32_t)(((uint64_t)(100U - lhs_pct)
                                  * (uint64_t)(100U - rhs_pct)
                                  + 50ULL)
                                 / 100ULL);
  *out_pct = 100U - keep_pct;
  return true;
}

static bool
rt_rel_rem_loss (const Rt *rt, const uint8_t dst_mac[6], const RtDec *sel,
                 uint32_t *out_pct)
{
  if (!rt || !dst_mac || !sel || !out_pct || sel->type != RT_REL)
    return false;
  bool found = false;
  uint32_t best = UINT32_MAX;
  for (uint32_t i = 0; i < rt->cnt; i++)
    {
      const Re *re = &rt->re_arr[i];
      if (re->state != RT_ACT)
        continue;
      if (re->r2d == 0)
        continue;
      if (memcmp (re->mac, dst_mac, 6) != 0)
        continue;
      if (memcmp (re->nhop_mac, sel->rel.relay_mac, 6) != 0)
        continue;
      if (re->adv_loss > 100)
        continue;
      if (!found || re->adv_loss < best)
        {
          best = re->adv_loss;
          found = true;
        }
    }
  if (!found)
    return false;
  *out_pct = best;
  return true;
}

static bool
rt_show_loss (const Rt *rt, const uint8_t dst_mac[6], const RtDec *sel,
              uint32_t *out_pct)
{
  if (!rt || !dst_mac || !sel || !out_pct)
    return false;
  if (sel->type == RT_DIR)
    {
      for (uint32_t i = 0; i < rt->cnt; i++)
        {
          const Re *re = &rt->re_arr[i];
          if (re->state != RT_ACT || re->r2d != 0)
            continue;
          if (memcmp (re->mac, dst_mac, 6) != 0)
            continue;
          if (memcmp (re->ep_ip, sel->dir.ip, 16) != 0
              || re->ep_port != sel->dir.port)
            continue;
          return rt_loss_pct_get (re, out_pct);
        }
      return false;
    }
  if (sel->type == RT_REL)
    {
      for (uint32_t i = 0; i < rt->cnt; i++)
        {
          const Re *re = &rt->re_arr[i];
          if (re->state != RT_ACT || re->r2d != 0)
            continue;
          if (memcmp (re->mac, sel->rel.relay_mac, 6) != 0)
            continue;
          if (memcmp (re->ep_ip, sel->rel.relay_ip, 16) != 0
              || re->ep_port != sel->rel.relay_port)
            continue;
          uint32_t loc_pct = 0;
          uint32_t rem_pct = 0;
          if (!rt_loss_pct_get (re, &loc_pct))
            return false;
          if (!rt_rel_rem_loss (rt, dst_mac, sel, &rem_pct))
            return false;
          return loss_pct_compose (loc_pct, rem_pct, out_pct);
        }
      return false;
    }
  return false;
}

static int32_t
rt_rel_rem_rtt (const Rt *rt, const uint8_t dst_mac[6], const RtDec *sel)
{
  if (!rt || !dst_mac || !sel || sel->type != RT_REL)
    return RT_F_INF;
  int32_t m_rd = RT_F_INF;
  for (uint32_t i = 0; i < rt->cnt; i++)
    {
      const Re *re = &rt->re_arr[i];
      if (re->state != RT_ACT)
        continue;
      if (re->r2d == 0)
        continue;
      if (memcmp (re->mac, dst_mac, 6) != 0)
        continue;
      if (memcmp (re->nhop_mac, sel->rel.relay_mac, 6) != 0)
        continue;
      int32_t m_adv = re->rt_m;
      if (m_adv == RT_F_INF)
        continue;
      if (m_adv < m_rd)
        m_rd = m_adv;
    }
  return m_rd;
}

static int32_t
rt_loc_rtt (const Rt *rt, const uint8_t dst_mac[6], const uint8_t ip[16],
            uint16_t port, bool use_tcp)
{
  if (!rt || !ip || port == 0)
    return RT_F_INF;
  if (use_tcp)
    return RT_F_INF;
  int32_t best = RT_F_INF;
  for (uint32_t i = 0; i < rt->cnt; i++)
    {
      const Re *re = &rt->re_arr[i];
      if (re->state != RT_ACT)
        continue;
      if (re->r2d != 0)
        continue;
      if (dst_mac && memcmp (re->mac, dst_mac, 6) != 0)
        continue;
      if (memcmp (re->ep_ip, ip, 16) != 0)
        continue;
      if (re->ep_port != port)
        continue;
      int32_t m = re->rt_m;
      if (m < best)
        best = m;
    }
  return best;
}

static int32_t
rt_show_rtt (const Rt *rt, const uint8_t dst_mac[6], const RtDec *sel,
             bool use_tcp)
{
  if (!rt || !dst_mac || !sel)
    return RT_F_INF;
  if (sel->type == RT_DIR)
    return rt_loc_rtt (rt, dst_mac, sel->dir.ip, sel->dir.port, use_tcp);
  if (sel->type == RT_REL)
    {
      int32_t m_rd = rt_rel_rem_rtt (rt, dst_mac, sel);
      int32_t m_lr = rt_loc_rtt (rt, sel->rel.relay_mac, sel->rel.relay_ip,
                                 sel->rel.relay_port, use_tcp);
      if (m_rd == RT_F_INF || m_lr == RT_F_INF)
        return RT_F_INF;
      int64_t tot = (int64_t)m_lr + (int64_t)m_rd;
      if (tot >= RT_F_INF)
        return RT_F_INF - 1;
      if (tot <= -RT_F_INF)
        return -RT_F_INF + 1;
      return (int32_t)tot;
    }
  return RT_F_INF;
}

typedef struct
{
  char dst[INET6_ADDRSTRLEN + 2];
  char path[832];
  char via[INET6_ADDRSTRLEN + 2];
  char st[10];
  char mtu[64];
  char metric_s[16];
  char rtt_s[16];
  char loss_s[16];
  int32_t metric;
  int32_t rtt;
  int loss;
} RRow;

static int
status_row_cmp (const void *a, const void *b)
{
  const RRow *ra = (const RRow *)a;
  const RRow *rb = (const RRow *)b;
  if (ra->metric != rb->metric)
    return (ra->metric < rb->metric) ? -1 : 1;
  if (ra->rtt != rb->rtt)
    return (ra->rtt < rb->rtt) ? -1 : 1;
  return strcmp (ra->path, rb->path);
}

static int
status_map_cmp (const void *a, const void *b)
{
  const RtMap *ma = *(RtMap *const *)a;
  const RtMap *mb = *(RtMap *const *)b;
  return memcmp (ma->mac, mb->mac, 6);
}

static int
status_ep_cmp (const void *a, const void *b)
{
  const Re *ra = *(const Re *const *)a;
  const Re *rb = *(const Re *const *)b;
  int cmp = memcmp (ra->mac, rb->mac, 6);
  if (cmp != 0)
    return cmp;
  cmp = memcmp (ra->ep_ip, rb->ep_ip, 16);
  if (cmp != 0)
    return cmp;
  if (ra->ep_port != rb->ep_port)
    return (ra->ep_port < rb->ep_port) ? -1 : 1;
  return 0;
}

static void
fmt_ep (char *buf, size_t cap, const uint8_t ip[16], uint16_t port)
{
  char ip_str[INET6_ADDRSTRLEN];
  if (ip[0] == 0 && ip[1] == 0 && ip[10] == 0xff && ip[11] == 0xff)
    inet_ntop (AF_INET, ip + 12, ip_str, sizeof (ip_str));
  else
    inet_ntop (AF_INET6, ip, ip_str, sizeof (ip_str));
  snprintf (buf, cap, "%s:%u", ip_str, port);
}

static void
fmt_id (char *buf, size_t cap, uint64_t id)
{
  uint8_t mac[6];
  for (int i = 5; i >= 0; i--)
    {
      mac[i] = (uint8_t)id;
      id >>= 8;
    }
  fmt_mac (buf, cap, mac);
}

static void
status_row_fill (RRow *row, Rt *rt, const Cfg *cfg, const uint8_t dst[6],
                 const Pth *p)
{
  char dst_str[INET6_ADDRSTRLEN];
  fmt_mac (dst_str, sizeof (dst_str), dst);
  const uint8_t *tx_ip = p->ep_ip;
  uint16_t tx_port = p->ep_port;
  Re nh;
  bool ep_ok = (p->r2d == 0) || rt_dir_fnd (rt, p->nhop_mac, &nh);
  if (p->r2d != 0 && ep_ok)
    {
      tx_ip = nh.ep_ip;
      tx_port = nh.ep_port;
    }
  char ep_str[64];
  if (ep_ok)
    fmt_ep (ep_str, sizeof (ep_str), tx_ip, tx_port);
  else
    snprintf (ep_str, sizeof (ep_str), "-");
  if (p->r2d == 0)
    {
      snprintf (row->path, sizeof (row->path), "%s", dst_str);
      snprintf (row->via, sizeof (row->via), "%s", dst_str);
    }
  else if (p->path_len > 0)
    {
      size_t off = 0;
      row->path[0] = '\0';
      for (uint32_t pi = 0; pi < p->path_len; pi++)
        {
          if (off >= sizeof (row->path))
            break;
          char id_str[INET6_ADDRSTRLEN];
          fmt_id (id_str, sizeof (id_str), p->path[pi]);
          int w = snprintf (row->path + off, sizeof (row->path) - off,
                            "%s%s", pi ? " " : "", id_str);
          if (w < 0)
            break;
          off += (size_t)w;
        }
      fmt_id (row->via, sizeof (row->via), p->path[0]);
    }
  else
    {
      char nh_str[INET6_ADDRSTRLEN];
      fmt_mac (nh_str, sizeof (nh_str), p->nhop_mac);
      snprintf (row->path, sizeof (row->path), "%s %s", nh_str, dst_str);
      snprintf (row->via, sizeof (row->via), "%s", nh_str);
    }
  strcpy (row->st, p->state == RT_ACT   ? "active"
                   : p->state == RT_PND ? "pending"
                                        : "via");
  RtDec dec;
  memset (&dec, 0, sizeof (dec));
  if (p->r2d == 0)
    {
      dec.type = RT_DIR;
      memcpy (dec.dir.ip, p->ep_ip, 16);
      dec.dir.port = p->ep_port;
    }
  else
    {
      if (ep_ok)
        {
          dec.type = RT_REL;
          memcpy (dec.rel.relay_ip, tx_ip, 16);
          dec.rel.relay_port = tx_port;
          memcpy (dec.rel.relay_mac, p->nhop_mac, 6);
        }
      else
        dec.type = RT_NONE;
    }
  bool use_tcp = ep_ok && tap_tx_use_tcp (rt, cfg, tx_ip, tx_port);
  row->metric = rt_pth_metric (rt, p);
  if (row->metric == RT_F_INF)
    strcpy (row->metric_s, "-");
  else
    snprintf (row->metric_s, sizeof (row->metric_s), "%d", row->metric);
  int32_t rtt = rt_show_rtt (rt, dst, &dec, use_tcp);
  row->rtt = (rtt == RT_F_INF) ? -1 : rtt;
  if (row->rtt < 0)
    strcpy (row->rtt_s, "-");
  else
    snprintf (row->rtt_s, sizeof (row->rtt_s), "%dms", row->rtt);
  uint32_t loss_pct = 0;
  if (!use_tcp && rt_show_loss (rt, dst, &dec, &loss_pct))
    {
      row->loss = (int)loss_pct;
      snprintf (row->loss_s, sizeof (row->loss_s), "%u%%", loss_pct);
    }
  else
    {
      row->loss = -1;
      strcpy (row->loss_s, "-");
    }
  if (use_tcp || !ep_ok)
    strcpy (row->mtu, "-");
  else
    snprintf (row->mtu, sizeof (row->mtu), "%u", rt_mtu (rt, &dec));
}

static void
status_rsp_tx_local (Cry *cry_ctx, const uint8_t dst_ip[16], uint16_t dst_port,
                     uint32_t req_id, const char *txt, size_t txt_len)
{
  if (!cry_ctx || !dst_ip || !txt || txt_len == 0)
    return;

  int fd = socket (AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (fd < 0)
    return;

  struct sockaddr_in6 dst;
  memset (&dst, 0, sizeof (dst));
  dst.sin6_family = AF_INET6;
  dst.sin6_port = htons (dst_port);
  memcpy (dst.sin6_addr.s6_addr, dst_ip, 16);

  static uint8_t rsp_buf[UDP_PL_MAX];
  size_t chunk_cap = STAT_RSP_CHUNK_MAX;
  for (size_t off = 0; off < txt_len;)
    {
      size_t chunk_len = txt_len - off;
      if (chunk_len > chunk_cap)
        chunk_len = chunk_cap;
      size_t rsp_len = 0;
      if (!stat_rsp_bld (cry_ctx, req_id, txt_len, off,
                         (const uint8_t *)txt + off, chunk_len, NULL,
                         rsp_buf, &rsp_len))
        break;
      if (sendto (fd, rsp_buf, rsp_len, 0, (struct sockaddr *)&dst,
                  sizeof (dst))
          < 0)
        break;
      off += chunk_len;
    }
  close (fd);
}

static bool
rt_key_get (const uint8_t *frame, const uint8_t our_mac[6],
            uint8_t out_mac[6])
{
  if (!frame || !MAC_IS_VAL (frame))
    return false;
  memcpy (out_mac, frame, 6);
  return memcmp (out_mac, our_mac, 6) != 0;
}

static bool
mesh_dst_mac_from_frame (const uint8_t *frame, const uint8_t base_mac[6],
                         uint8_t out_mac[6])
{
  (void)base_mac;
  if (!frame || !MAC_IS_VAL (frame))
    return false;
  memcpy (out_mac, frame, 6);
  return true;
}

static bool
mesh_src_mac_from_frame (const uint8_t *frame, const uint8_t base_mac[6],
                         uint8_t out_mac[6])
{
  (void)base_mac;
  if (!frame || !MAC_IS_VAL (frame + ETH_ALEN))
    return false;
  memcpy (out_mac, frame + ETH_ALEN, 6);
  return true;
}


void
rt_loc_add (Rt *rt, const uint8_t our_mac[6], uint16_t port, uint8_t tp_mask,
            uint64_t now)
{
  struct ifaddrs *ifaddr = NULL;
  if (getifaddrs (&ifaddr) != 0)
    return;
  for (struct ifaddrs *ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next)
    {
      if (!ifa->ifa_addr)
        continue;
      if ((ifa->ifa_flags & IFF_LOOPBACK) != 0)
        continue;
      if ((ifa->ifa_flags & IFF_UP) == 0)
        continue;
      uint8_t ip[16] = { 0 };
      bool is_ok = false;
      if (ifa->ifa_addr->sa_family == AF_INET)
        {
          struct sockaddr_in *sa = (struct sockaddr_in *)ifa->ifa_addr;
          ip[10] = 0xff;
          ip[11] = 0xff;
          memcpy (ip + 12, &sa->sin_addr, 4);
          is_ok = true;
        }
      else if (ifa->ifa_addr->sa_family == AF_INET6)
        {
          struct sockaddr_in6 *sa6 = (struct sockaddr_in6 *)ifa->ifa_addr;
          memcpy (ip, &sa6->sin6_addr, 16);
          is_ok = true;
        }
      if (!is_ok)
        continue;
      if (!is_underlay_ip (ip))
        continue;
      if (!is_ip_v4m (ip) && IS_LLA_VAL (ip))
        continue;
      Re s_re;
      memset (&s_re, 0, sizeof (s_re));
      memcpy (s_re.mac, our_mac, 6);
      memcpy (s_re.ep_ip, ip, 16);
      s_re.ep_port = port;
      s_re.state = RT_ACT;
      s_re.tp_mask = tp_mask;
      s_re.sm_m = 0;
      s_re.rt_m = 0;
      s_re.adv_m = 0;
      s_re.rto = RTO_INIT;
      memcpy (s_re.nhop_mac, our_mac, 6);
      rt_upd (rt, &s_re, now);
    }
  freeifaddrs (ifaddr);
}

static bool
pool_has_peer (const PPool *pool, const uint8_t ip[16], uint16_t port)
{
  for (int i = 0; i < pool->cnt; i++)
    {
      if (memcmp (pool->re_arr[i].ip, ip, 16) == 0
          && pool->re_arr[i].port == port)
        return true;
    }
  return false;
}

static int
static_peers_apply (Rt *rt, PPool *pool, const P *peers, int peer_cnt,
                    uint64_t ts)
{
  int add_cnt = 0;
  for (int i = 0; i < peer_cnt; i++)
    {
      Re ne;
      memset (&ne, 0, sizeof (ne));
      memcpy (ne.ep_ip, peers[i].ip, 16);
      ne.ep_port = peers[i].port;
      ne.is_static = true;
      ne.state = RT_PND;
      ne.rto = RTO_INIT;
      rt_upd (rt, &ne, ts);
      if (!pool_has_peer (pool, peers[i].ip, peers[i].port))
        {
          int old_cnt = pool->cnt;
          pp_add (pool, peers[i].ip, peers[i].port, ts, true);
          if (pool->cnt > old_cnt)
            add_cnt++;
        }
    }
  return add_cnt;
}

void
cfg_reload_apply (Cfg *cfg, Cry *cry_ctx, Rt *rt, PPool *pool,
                  const char *cfg_path, uint64_t ts,
                  pthread_rwlock_t *snap_lk)
{
  Cfg new_cfg;
  if (cfg_load (cfg_path, &new_cfg) != 0)
    return;
  bogon_cfg_apply (&new_cfg);
  if (memcmp (cfg->mac, new_cfg.mac, 6) != 0)
    fprintf (stderr, "main: address changed in config but not hot-applied\n");
  if (cfg->port != new_cfg.port || cfg->l_exp != new_cfg.l_exp)
      fprintf (stderr,
             "main: port changed in config but not hot-applied\n");
  if (cfg->mtu != new_cfg.mtu)
    {
      if (tap_mtu_set (cfg->ifname, new_cfg.mtu) == 0)
        {
          cfg->mtu = new_cfg.mtu;
          fprintf (stderr, "main: reloaded tap mtu to %u\n",
                   (unsigned)cfg->mtu);
        }
      else
        fprintf (stderr, "main: failed to reload tap mtu to %u\n",
                 (unsigned)new_cfg.mtu);
    }
  if (cfg->mtu_probe != new_cfg.mtu_probe)
    {
      cfg->mtu_probe = new_cfg.mtu_probe;
      rt_mtu_probe_set (rt, cfg->mtu_probe);
      if (!cfg->mtu_probe)
        rt_mtu_probe_idle (rt);
      fprintf (stderr, "main: reloaded mtu_probe mode\n");
    }
  if (cfg->p2p != new_cfg.p2p)
    {
      cfg->p2p = new_cfg.p2p;
      fprintf (stderr, "main: reloaded p2p mode\n");
    }
  if (cfg->tp_mask != new_cfg.tp_mask
      || cfg->tp_pref_len != new_cfg.tp_pref_len
      || (cfg->tp_pref_len > 0
          && memcmp (cfg->tp_pref, new_cfg.tp_pref, cfg->tp_pref_len) != 0))
    {
      free (cfg->tp_pref);
      cfg->tp_mask = new_cfg.tp_mask;
      cfg->tp_pref_len = new_cfg.tp_pref_len;
      cfg->tp_pref_cap = new_cfg.tp_pref_cap;
      cfg->tp_pref = new_cfg.tp_pref;
      new_cfg.tp_pref = NULL;
      new_cfg.tp_pref_cap = 0;
      new_cfg.tp_pref_len = 0;
      fprintf (stderr, "main: reloaded transport mode\n");
    }
  if (cfg->bogon_cnt != new_cfg.bogon_cnt
      || (cfg->bogon_cnt > 0
          && memcmp (cfg->bogon_arr, new_cfg.bogon_arr,
                     sizeof (*cfg->bogon_arr) * cfg->bogon_cnt)
                 != 0))
    {
      free (cfg->bogon_arr);
      cfg->bogon_cnt = new_cfg.bogon_cnt;
      cfg->bogon_cap = new_cfg.bogon_cap;
      cfg->bogon_arr = new_cfg.bogon_arr;
      new_cfg.bogon_arr = NULL;
      new_cfg.bogon_cap = 0;
      new_cfg.bogon_cnt = 0;
      bogon_cfg_apply (cfg);
      fprintf (stderr, "main: reloaded bogon filter\n");
    }
  bool auth_rekey = cfg->auth_ibs != new_cfg.auth_ibs
                    || (!new_cfg.auth_ibs
                        && memcmp (cfg->psk, new_cfg.psk, 32) != 0)
                    || (new_cfg.auth_ibs
                        && (memcmp (cfg->ibs_mpk, new_cfg.ibs_mpk,
                                    IBS_MPK_SZ)
                                != 0
                            || memcmp (cfg->ibs_sk, new_cfg.ibs_sk,
                                      IBS_SK_SZ)
                                   != 0));
  if (auth_rekey)
    {
      memcpy (cfg->psk, new_cfg.psk, 32);
      cfg->auth_ibs = new_cfg.auth_ibs;
      memcpy (cfg->ibs_mpk, new_cfg.ibs_mpk, IBS_MPK_SZ);
      memcpy (cfg->ibs_sk, new_cfg.ibs_sk, IBS_SK_SZ);
      if (snap_lk)
        pthread_rwlock_wrlock (snap_lk);
      cry_free (cry_ctx);
      cry_init (cry_ctx, cfg->psk, cfg->auth_ibs);
      if (cfg->auth_ibs)
        cry_set_ibs (cry_ctx, cfg->ibs_mpk, cfg->ibs_sk);
      if (snap_lk)
        pthread_rwlock_unlock (snap_lk);
      fprintf (stderr, "main: reloaded auth material\n");
    }
  int peer_cnt = (int)new_cfg.peer_cnt;
  int add_cnt = static_peers_apply (rt, pool, new_cfg.peer_arr, peer_cnt,
                                    ts);
  cfg_free (&new_cfg);
  fprintf (stderr, "main: config reloaded, peers loaded=%d, peers added=%d\n",
           peer_cnt, add_cnt);
}

int
loop_run (const char *cfg_path, const Cfg *cfg_in, uint64_t sid,
          LoopReadyFn ready_fn, void *ready_arg)
{
  if (!cfg_path || !cfg_in)
    return 1;

  int rc = 1;
  Cfg cfg;
  if (cfg_cpy (&cfg, cfg_in) != 0)
    return 1;
  PPool pool;
  pp_init (&pool);
  Rt rt;
  rt_init (&rt);
  Adv adv;
  adv_init (&adv);
  rt_mtu_probe_set (&rt, cfg.mtu_probe);
  {
    uint16_t hw_mtu = udp_host_mtu_max ();
    rt_pmtu_ub_set (&rt, hw_mtu);
    rt_pmtu_base_set (&rt, cfg.default_phys_mtu);
  }
  memcpy (rt.our_mac, cfg.mac, 6);

  int tap_fd = -1;
  bool tap_created = false;
  static Udp udp;
  memset (&udp, 0, sizeof (udp));
  udp.fd = -1;
  bool udp_inited = false;
  TpRt tp_rt;
  bool tp_inited = false;
  static TapPipe tap_pipe;
  bool tap_pipe_inited = false;
  bool tap_inline = false;
  switch (cfg.tap_mode)
    {
    case TAP_MODE_INLINE:
      tap_inline = true;
      break;
    case TAP_MODE_PIPE:
      tap_inline = false;
      break;
    case TAP_MODE_AUTO:
    default:
      tap_inline = (cpu_aff_avail_cnt () <= 1);
      break;
    }
  int epfd = -1;
  int timer_fd = -1;
  int cfg_ifd = -1;
  bool u_w_watch = false;
  bool tap_w_watch = false;
  bool stdin_watch = false;

  (void)static_peers_apply (&rt, &pool, cfg.peer_arr,
                            (int)cfg.peer_cnt, sys_ts ());


  Cry cry_ctx;
  cry_init (&cry_ctx, cfg.psk, cfg.auth_ibs);
  if (cfg.auth_ibs)
    cry_set_ibs (&cry_ctx, cfg.ibs_mpk, cfg.ibs_sk);
  bool cry_inited = true;
  tap_stl_rm (cfg.ifname);
  tap_fd = tap_init (cfg.ifname);
  if (tap_fd < 0)
    {
      fprintf (stderr, "main: failed to create tap\n");
      goto out;
    }
  tap_created = true;
  if (tap_setup (&cfg) != 0)
    {
      fprintf (stderr, "main: failed to configure tap\n");
      goto out;
    }
  if (tap_mtu_set (cfg.ifname, cfg.mtu) != 0)
    {
      fprintf (stderr, "main: failed to configure tap mtu\n");
      goto out;
    }
  if (tap_link_up (cfg.ifname) != 0)
    {
      fprintf (stderr, "main: failed to set tap link up\n");
      goto out;
    }
  printf ("main: tap device %s created (mtu=%u).\n", cfg.ifname,
          (unsigned)cfg.mtu);

  uint16_t act_port = cfg.port;
  if (udp_init (&udp, &act_port) != 0)
    {
      fprintf (stderr, "main: failed to bind udp port %u\n", cfg.port);
      goto out;
    }
  udp_inited = true;
  udp_emsg_cb_set (on_udp_emsg);
  udp_unr_cb_set (on_udp_unr);
  udp_drn_cb_set (on_udp_drn);
  printf ("main: udp bound to port %u\n", act_port);
  rt_loc_add (&rt, cfg.mac, act_port, cfg.tp_mask, sys_ts ());
  if (tp_rt_init (&tp_rt, act_port) != 0)
    {
      fprintf (stderr, "main: failed to bind tcp port %u\n", act_port);
      goto out;
    }
  tp_inited = true;
  {
    char addr_str[INET6_ADDRSTRLEN] = { 0 };
    fmt_mac (addr_str, sizeof (addr_str), cfg.mac);
    const char *tp_str = cfg.tp_mask == (TP_MASK_UDP | TP_MASK_TCP)
                             ? "udp+tcp"
                             : (cfg.tp_mask == TP_MASK_UDP   ? "udp"
                                : (cfg.tp_mask == TP_MASK_TCP ? "tcp"
                                                              : "none"));
    const char *tm_str = cfg.tap_mode == TAP_MODE_INLINE   ? "inline"
                         : (cfg.tap_mode == TAP_MODE_PIPE ? "pipe"
                                                          : "auto");
    const TapCaps *caps = tap_caps ();
    printf ("main: effective: mac=%s port=%u transport=%s "
            "tap_mode=%s p2p=%s mtu=%u gso: tcp=%d udp=%d\n",
            addr_str, (unsigned)act_port, tp_str, tm_str,
            cfg.p2p ? "enable" : "disable", (unsigned)cfg.mtu,
            caps->tcp_gso ? 1 : 0, caps->udp_gso ? 1 : 0);
  }

  if (!tap_inline)
    {
      g_tap_pipe_drn = &tap_pipe;
      if (tap_pipe_init (&tap_pipe, tap_fd, &udp, &cry_ctx, sid) != 0)
        {
          fprintf (stderr, "main: failed to init tap pipeline\n");
          goto out;
        }
      tap_pipe_inited = true;
    }

  epfd = epoll_create1 (EPOLL_CLOEXEC);
  if (epfd < 0)
    {
      perror ("main: epoll_create1 failed");
      goto out;
    }

  struct epoll_event ev;
  memset (&ev, 0, sizeof (ev));
  ev.events = EPOLLIN;
  ev.data.u64 = tap_inline ? ID_TAP : ID_TAP_NOTE;
  if (epoll_ctl (epfd, EPOLL_CTL_ADD,
                 tap_inline ? tap_fd : tap_pipe_note_fd_get (&tap_pipe), &ev)
      != 0)
    {
      perror (tap_inline ? "main: epoll add tap failed"
                         : "main: epoll add tap note failed");
      goto out;
    }
  ev.events = EPOLLIN | EPOLLERR;
  ev.data.u64 = ID_UDP;
  if (epoll_ctl (epfd, EPOLL_CTL_ADD, udp.fd, &ev) != 0)
    {
      perror ("main: epoll add udp failed");
      goto out;
    }
  ev.events = EPOLLIN;
  ev.data.u64 = TP_EV_LISTEN;
  if (epoll_ctl (epfd, EPOLL_CTL_ADD, tp_rt_listen_fd_get (&tp_rt), &ev) != 0)
    {
      perror ("main: epoll add tcp listener failed");
      goto out;
    }
  tp_glb_bind (&tp_rt, epfd, &cry_ctx, &cfg, sid);
  tp_adm_bind (adm_glob (), &adv);

  timer_fd = timerfd_create (CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
  if (timer_fd < 0)
    {
      perror ("main: timerfd_create failed");
      goto out;
    }
  struct itimerspec its;
  memset (&its, 0, sizeof (its));
  its.it_value.tv_nsec = 1000000;
  its.it_interval.tv_sec = TICK_INTV;
  if (timerfd_settime (timer_fd, 0, &its, NULL) != 0)
    {
      perror ("main: timerfd_settime failed");
      goto out;
    }
  ev.events = EPOLLIN;
  ev.data.u64 = ID_TMR;
  if (epoll_ctl (epfd, EPOLL_CTL_ADD, timer_fd, &ev) != 0)
    {
      perror ("main: epoll add timer failed");
      goto out;
    }

  if (isatty (STDIN_FILENO))
    {
      tty_raw ();
      int stdin_flg = fcntl (STDIN_FILENO, F_GETFL, 0);
      if (stdin_flg >= 0)
        (void)fcntl (STDIN_FILENO, F_SETFL, stdin_flg | O_NONBLOCK);
      ev.events = EPOLLIN;
      ev.data.u64 = ID_STD;
      if (epoll_ctl (epfd, EPOLL_CTL_ADD, STDIN_FILENO, &ev) == 0)
        stdin_watch = true;
    }

  char *cfg_dir = NULL;
  char cfg_file[NAME_MAX];
  const char *cfg_name = cfg_path;
  const char *slash = strrchr (cfg_path, '/');
  if (slash)
    {
      size_t dlen = (size_t)(slash - cfg_path);
      cfg_dir = malloc (dlen + 1U);
      if (!cfg_dir)
        {
          fprintf (stderr,
                   "main: out of memory while preparing config watcher\n");
          goto out;
        }
      memcpy (cfg_dir, cfg_path, dlen);
      cfg_dir[dlen] = '\0';
      cfg_name = slash + 1;
    }
  else
    {
      cfg_dir = strdup (".");
      if (!cfg_dir)
        {
          fprintf (stderr,
                   "main: out of memory while preparing config watcher\n");
          goto out;
        }
    }
  size_t cfg_name_len = strlen (cfg_name);
  if (cfg_name_len >= sizeof (cfg_file))
    cfg_name_len = sizeof (cfg_file) - 1;
  memcpy (cfg_file, cfg_name, cfg_name_len);
  cfg_file[cfg_name_len] = '\0';

  cfg_ifd = inotify_init1 (IN_NONBLOCK | IN_CLOEXEC);
  if (cfg_ifd < 0)
    {
      fprintf (stderr, "main: inotify init failed; config reload disabled\n");
    }
  else
    {
      int wd
          = inotify_add_watch (cfg_ifd, cfg_dir, IN_CLOSE_WRITE | IN_MOVED_TO);
      if (wd < 0)
        {
          fprintf (stderr, "main: inotify watch failed for %s\n", cfg_dir);
          close (cfg_ifd);
          cfg_ifd = -1;
        }
      else
        {
          ev.events = EPOLLIN;
          ev.data.u64 = ID_CFG;
          if (epoll_ctl (epfd, EPOLL_CTL_ADD, cfg_ifd, &ev) != 0)
            {
              fprintf (stderr, "main: epoll add cfg watcher failed\n");
              close (cfg_ifd);
              cfg_ifd = -1;
            }
          else
            {
              fprintf (stderr, "main: config watcher active: %s\n", cfg_path);
            }
        }
    }

  printf ("main: nmesh running; entering epoll loop\n");
  if (stdin_watch)
    printf ("main: type 's' and press enter to view routing table\n");
  fflush (stdout);

  on_tmr (timer_fd, &udp, &cry_ctx, &rt, &cfg, act_port, sid, &pool, &adv);
  rt_adv_dirty_set (&rt);
  if (!tap_inline)
    {
      tap_pipe_sync (&tap_pipe, &rt, &cfg, sys_ts ());
      if (tap_pipe_start (&tap_pipe) != 0)
        {
          fprintf (stderr, "main: failed to start tap pipeline threads\n");
          goto out;
        }
    }
  udp_ep_upd (epfd, udp.fd, udp_w_want (&udp), &u_w_watch);
  if (ready_fn)
    ready_fn (ready_arg);
  rc = 0;
  LoopRxCtx tcp_rx_ctx = { .tap_fd = tap_fd,
                           .udp = &udp,
                           .cry_ctx = &cry_ctx,
                           .rt = &rt,
                           .cfg = &cfg,
                           .sid = sid,
                           .pool = &pool,
                           .adv = &adv,
                           .adm = adm_glob () };

  struct epoll_event ev_arr[EV_MAX];
  while (1)
    {
      int nev = epoll_wait (epfd, ev_arr, EV_MAX, -1);
      if (nev < 0)
        {
          if (errno == EINTR)
            continue;
          perror ("main: epoll_wait failed");
          rc = 1;
          break;
        }
      uint64_t loop_now = sys_ts ();
      for (int i = 0; i < nev; i++)
        {
          uint64_t tok = ev_arr[i].data.u64;
          if (tok == ID_TAP)
            {
              if ((ev_arr[i].events & EPOLLOUT) != 0)
                tap_tx_flush (tap_fd);
              if ((ev_arr[i].events & EPOLLIN) != 0)
                {
                  tp_batch_begin ();
                  on_tap (tap_fd, &udp, &cry_ctx, &rt, &cfg, sid, loop_now);
                  tp_batch_end ();
                }
              udp_ep_upd (epfd, udp.fd, udp_w_want (&udp), &u_w_watch);
            }
          else if (tok == ID_TAP_TX)
            {
              tap_tx_flush (tap_fd);
            }
          else if (tok == ID_TAP_NOTE)
            {
              tp_batch_begin ();
              tap_pipe_note_hnd (&tap_pipe);
              tp_batch_end ();
              udp_ep_upd (epfd, udp.fd, udp_w_want (&udp), &u_w_watch);
            }
          else if (tok == ID_UDP)
            {
              tp_batch_begin ();
              if ((ev_arr[i].events & EPOLLIN) != 0)
                {
                  do
                    {
                      on_udp (tap_fd, &udp, &cry_ctx, &rt, &cfg, sid, &pool, &adv);
                    }
                  while (udp_rx_pending (&udp));
                }
              if ((ev_arr[i].events & EPOLLERR) != 0)
                {
                  uint8_t dst_ip[16];
                  uint16_t dst_port = 0;
                  uint16_t pmtu = 0;
                  while (udp_err_rd (&udp, dst_ip, &dst_port, &pmtu) == 0)
                    rt_pmtu_ptb_ep (&rt, dst_ip, dst_port, pmtu, sys_ts ());
                }
              if ((ev_arr[i].events & EPOLLOUT) != 0
                  && udp_w_hnd (&udp) > 0 && !tap_inline)
                tap_pipe_kick (&tap_pipe);
              tp_batch_end ();
              udp_ep_upd (epfd, udp.fd, udp_w_want (&udp), &u_w_watch);
            }
          else if (tok == TP_EV_LISTEN)
            {
              tp_rt_accept_ready (&tp_rt, epfd);
            }
          else if ((tok & TP_EV_CONN_BASE) == TP_EV_CONN_BASE)
            {
              tp_batch_begin ();
              tp_rt_conn_ready (&tp_rt, epfd, (int)(tok & 0xffffffffU),
                                ev_arr[i].events, &rt, &cfg, on_tcp_frame,
                                &tcp_rx_ctx);
              gro_fls_all (tap_fd);
              tp_batch_end ();
              udp_ep_upd (epfd, udp.fd, udp_w_want (&udp), &u_w_watch);
            }
          else if (tok == ID_TMR)
            {
              on_tmr (timer_fd, &udp, &cry_ctx, &rt, &cfg, act_port, sid,
                      &pool, &adv);
              tp_rt_tick (&tp_rt, &rt, &cfg);
              if (!tap_inline)
                tap_pipe_sync (&tap_pipe, &rt, &cfg, sys_ts ());
              udp_ep_upd (epfd, udp.fd, udp_w_want (&udp), &u_w_watch);
            }
          else if (tok == ID_STD)
            {
              on_std (STDIN_FILENO, &rt, &cfg, &pool);
            }
          else if (tok == ID_CFG && cfg_ifd >= 0)
            {
              char evbuf[4096];
              ssize_t n = read (cfg_ifd, evbuf, sizeof (evbuf));
              if (n > 0)
                {
                  bool need_reload = false;
                  for (ssize_t off = 0; off < n;)
                    {
                      struct inotify_event *ie
                          = (struct inotify_event *)(evbuf + off);
                      if (ie->len > 0 && strcmp (ie->name, cfg_file) == 0
                          && ((ie->mask & IN_CLOSE_WRITE)
                              || (ie->mask & IN_MOVED_TO)))
                        need_reload = true;
                      off += (ssize_t)sizeof (struct inotify_event)
                             + (ssize_t)ie->len;
                    }
                  if (need_reload)
                    {
                      uint64_t now = sys_ts ();
                      cfg_reload_apply (&cfg, &cry_ctx, &rt, &pool, cfg_path,
                                        now,
                                        tap_inline ? NULL : &tap_pipe.snap_lk);
                      if (!tap_inline)
                        tap_pipe_sync (&tap_pipe, &rt, &cfg, now);
                    }
                }
            }
        }
      tap_tx_ep_upd (epfd, tap_fd, tap_inline, &tap_w_watch);
      adv_tick (&udp, &cry_ctx, &rt, &cfg, &adv, loop_now,
                cry_ctx.auth_ibs ? adm_glob () : NULL);
      prb_kick_drn (&udp, &cry_ctx, &rt, &cfg, sid, loop_now);
      udp_ep_upd (epfd, udp.fd, udp_w_want (&udp), &u_w_watch);
    }

out:
  adv_free (&adv);
  tp_glb_unbind ();
  if (cfg_ifd >= 0)
    close (cfg_ifd);
  free (cfg_dir);
  if (timer_fd >= 0)
    close (timer_fd);
  if (epfd >= 0)
    close (epfd);
  if (tap_pipe_inited)
    tap_pipe_free (&tap_pipe);
  if (tp_inited)
    tp_rt_free (&tp_rt);
  if (udp_inited)
    udp_free (&udp);
  if (cry_inited)
    cry_free (&cry_ctx);
  if (tap_fd >= 0)
    close (tap_fd);
  if (tap_created)
    tap_iface_cleanup (cfg.ifname);
  rt_free (&rt);
  pp_free (&pool);
  cfg_free (&cfg);
  return rc;
}


typedef struct
{
  uint8_t rt_key[6];
  uint8_t tx_mac[6];
  uint8_t tx_ip[16];
  uint16_t tx_port;
  uint16_t pmtu;
  uint16_t vnet_cap;
  RtDecT type;
  uint8_t rel_f;
  bool use_tcp;
  bool is_val;
} TapTxPath;

typedef struct
{
  uint8_t dest_mac[6];
  TapTxPath tx_path;
  uint64_t val_ts;
  bool is_val;
} TapFast;

typedef struct
{
  const uint8_t *frm;
  size_t frm_len;
  size_t mac_hl;
  size_t ip_hl;
  size_t udp_off;
  size_t pl_off;
  size_t pl_len;
  size_t pl_pos;
  size_t seg_pl;
  uint32_t sum_base;
  bool is_v6;
} TapUso;

typedef struct
{
  const uint8_t *frm;
  size_t frm_len;
  size_t mac_hl;
  size_t ip_hl;
  size_t tcp_off;
  size_t pl_off;
  size_t pl_len;
  size_t pl_pos;
  size_t seg_pl;
  uint8_t tcp_hl;
  uint8_t tcp_flags;
  uint32_t seq0;
  bool is_v6;
} TapTso;

#define TAP_TSO_PAR_MIN 12
#define TAP_TSO_PAR_MAX 64

typedef struct
{
  pthread_t tid;
  pthread_mutex_t mtx;
  pthread_cond_t cv;
  pthread_cond_t done_cv;
  bool is_on;
  bool is_busy;
  bool result_held;
  bool stop;
  bool ok;
  TapTso tso;
  Cry *cry_ctx;
  CryKey key;
  TapTxPath tx_path;
  uint64_t cnt_base;
  uint16_t max_vnet;
  bool fast_on;
  int seg_bgn;
  int seg_end;
  uint8_t (*buf_arr)[TAP_F_MAX + TAP_HR + TAP_TR];
  size_t len_arr[TAP_TSO_PAR_MAX];
  UdpMsg msg_arr[TAP_TSO_PAR_MAX];
  int msg_cnt;
} TapTsoPar;

static TapTsoPar g_tso_par;
static pthread_once_t g_tso_par_once = PTHREAD_ONCE_INIT;

typedef struct
{
  uint64_t l_nh_ts;
  TapFast fast_path[256];
  uint8_t (*flood_mac)[6];
  size_t flood_mac_cap;
  uint8_t (*frag_bufs)[UDP_PL_MAX + TAP_HR];
  uint8_t (*uso_bufs)[TAP_F_MAX + TAP_HR + TAP_TR];
  uint8_t (*flood_frm)[TAP_F_MAX + TAP_HR + TAP_TR];
  UdpMsg *batch_arr;
  int bc;
} TapRun;

static _Thread_local TapRun *g_tap_run;
#define TAP_RING_MAX 32
static _Thread_local uint8_t (*g_tap_frame_bufs)[TAP_F_MAX + TAP_HR + TAP_TR];

static void *
buf_alloc_align (size_t align, size_t size)
{
  void *ptr = NULL;
  if (size == 0)
    return NULL;
  if (posix_memalign (&ptr, align, size) != 0)
    return NULL;
  return ptr;
}

static bool
loop_arr_rsv (void **arr, size_t *cap, size_t need, size_t elem_sz)
{
  if (!arr || !cap)
    return false;
  if (need <= *cap)
    return true;
  size_t new_cap = *cap ? *cap : 1;
  while (new_cap < need)
    {
      if (new_cap > (SIZE_MAX / 2U))
        {
          new_cap = need;
          break;
        }
      new_cap *= 2U;
    }
  if (elem_sz == 0 || new_cap > (SIZE_MAX / elem_sz))
    return false;
  void *new_arr = realloc (*arr, elem_sz * new_cap);
  if (!new_arr)
    return false;
  *arr = new_arr;
  *cap = new_cap;
  return true;
}

static TapRun *
tap_run_get (void)
{
  if (g_tap_run)
    return g_tap_run;
  TapRun *tap_run = calloc (1, sizeof (*tap_run));
  if (!tap_run)
    return NULL;
  tap_run->frag_bufs
      = buf_alloc_align (32, sizeof (*tap_run->frag_bufs) * 64);
  tap_run->uso_bufs = buf_alloc_align (32,
                                       sizeof (*tap_run->uso_bufs)
                                           * TAP_TSO_PAR_MAX);
  tap_run->flood_frm = buf_alloc_align (32, sizeof (*tap_run->flood_frm));
  tap_run->batch_arr = calloc (BATCH_MAX, sizeof (*tap_run->batch_arr));
  if (!tap_run->frag_bufs || !tap_run->uso_bufs || !tap_run->flood_frm
      || !tap_run->batch_arr)
    {
      free (tap_run->batch_arr);
      free (tap_run->flood_frm);
      free (tap_run->uso_bufs);
      free (tap_run->frag_bufs);
      free (tap_run);
      return NULL;
    }
  g_tap_run = tap_run;
  return tap_run;
}

static uint8_t (*
tap_frame_bufs_get (void))[TAP_F_MAX + TAP_HR + TAP_TR]
{
  if (g_tap_frame_bufs)
    return g_tap_frame_bufs;
  g_tap_frame_bufs
      = buf_alloc_align (32, sizeof (*g_tap_frame_bufs) * TAP_RING_MAX);
  return g_tap_frame_bufs;
}

static bool tap_data_fast_bld_cnt (const CryKey *key,
                                   const TapTxPath *tx_path, uint64_t cnt,
                                   uint8_t *vnet_frame, size_t vnet_len,
                                   UdpMsg *msg);

static void tap_rel_pulse (Udp *udp, Cry *cry_ctx, Rt *rt, const Cfg *cfg,
                           uint64_t now, uint64_t sid,
                           const TapTxPath *tx_path);
static void tap_tx_mark (Rt *rt, uint64_t now, const TapTxPath *tx_path);

static bool tap_data_tx (Udp *udp, Cry *cry_ctx, Rt *rt, const Cfg *cfg,
                         uint64_t sid, uint64_t now, uint8_t *vnet_frame,
                         size_t vnet_len,
                         uint8_t frag_bufs[BATCH_MAX][UDP_PL_MAX + TAP_HR],
                         UdpMsg batch_arr[BATCH_MAX], int *bc,
                         TapFast fast_path[256], uint64_t *l_nh_ts,
                         const TapTxPath *tx_path, bool pulse_apply,
                         bool tx_ack_apply, bool mss_apply);

static bool tap_data_fast (Udp *udp, Cry *cry_ctx, const CryKey *key,
                           const TapTxPath *tx_path, uint64_t now,
                           uint8_t *vnet_frame, size_t vnet_len,
                           UdpMsg batch_arr[BATCH_MAX], int *bc);
static bool tap_data_fast_cnt (Udp *udp, const CryKey *key,
                               const TapTxPath *tx_path, uint64_t now,
                               uint64_t cnt, uint8_t *vnet_frame,
                               size_t vnet_len, UdpMsg batch_arr[BATCH_MAX],
                               int *bc);
static bool tap_msg_add (Udp *udp, const UdpMsg *msg, uint64_t now,
                         UdpMsg batch_arr[BATCH_MAX], int *bc);

static inline uint16_t
tap_u16_rd (const uint8_t *p)
{
  return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static inline void
tap_u16_wr (uint8_t *p, uint16_t v)
{
  p[0] = (uint8_t)(v >> 8);
  p[1] = (uint8_t)(v & 0xffU);
}

static inline uint32_t
tap_u32_rd (const uint8_t *p)
{
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
         | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline void
tap_u32_wr (uint8_t *p, uint32_t v)
{
  p[0] = (uint8_t)(v >> 24);
  p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);
  p[3] = (uint8_t)(v & 0xffU);
}

static uint32_t
tap_sum_add (uint32_t sum, const uint8_t *buf, size_t len)
{
  while (len > 1)
    {
      sum += ((uint32_t)buf[0] << 8) | buf[1];
      buf += 2;
      len -= 2;
    }
  if (len != 0)
    sum += (uint32_t)buf[0] << 8;
  return sum;
}

static uint16_t
tap_sum_fld (uint32_t sum)
{
  while ((sum >> 16) != 0)
    sum = (sum & 0xffffU) + (sum >> 16);
  return (uint16_t)(~sum & 0xffffU);
}

static uint16_t
tap_ip4_sum (const uint8_t *ip4, size_t ip_hl)
{
  uint32_t sum = 0;
  for (size_t i = 0; i < ip_hl; i += 2)
    {
      if (i == 10)
        continue;
      sum += ((uint32_t)ip4[i] << 8) | ip4[i + 1];
    }
  return tap_sum_fld (sum);
}

static uint32_t
tap_udp_sum_base (const uint8_t *ip, const uint8_t *udp, bool is_v6)
{
  uint32_t sum = 0;
  if (is_v6)
    {
      sum = tap_sum_add (sum, ip + 8, 32);
    }
  else
    {
      sum = tap_sum_add (sum, ip + 12, 8);
    }
  sum += 17U;
  (void)udp;
  return sum;
}

static uint16_t
tap_sum_part (uint32_t sum)
{
  while ((sum >> 16) != 0)
    sum = (sum & 0xffffU) + (sum >> 16);
  return (uint16_t)(sum & 0xffffU);
}

static uint16_t
tap_l4_part_v4 (const uint8_t *ip4, uint8_t proto, size_t l4_len)
{
  uint32_t sum = tap_sum_add (0, ip4 + 12, 8);
  sum += proto;
  sum += (uint16_t)l4_len;
  return tap_sum_part (sum);
}

static uint16_t
tap_l4_part_v6 (const uint8_t *ip6, uint8_t proto, size_t l4_len)
{
  uint32_t sum = tap_sum_add (0, ip6 + 8, 32);
  sum += (uint32_t)((l4_len >> 16) & 0xffffU);
  sum += (uint32_t)(l4_len & 0xffffU);
  sum += proto;
  return tap_sum_part (sum);
}

static void
tap_seg_vnet_csum (uint8_t *dst_vnet, size_t csum_start, uint16_t csum_off)
{
  struct virtio_net_hdr vh;
  memset (&vh, 0, sizeof (vh));
  vh.flags = VIRTIO_NET_HDR_F_NEEDS_CSUM;
  vh.csum_start = (uint16_t)csum_start;
  vh.csum_offset = csum_off;
  memcpy (dst_vnet, &vh, sizeof (vh));
}

static bool
tap_vnet_hdr_load (const uint8_t *vnet_frm, size_t vnet_len,
                   struct virtio_net_hdr *vh)
{
  if (!vnet_frm || !vh || vnet_len < sizeof (*vh) || VNET_HL < sizeof (*vh))
    return false;
  memcpy (vh, vnet_frm, sizeof (*vh));
  return true;
}

static bool
tap_tso_fit (const uint8_t *vnet_frm, size_t vnet_len, TapTso *tso)
{
  if (!vnet_frm || !tso || vnet_len <= VNET_HL + ETH_HLEN + 20U + 20U)
    return false;
  struct virtio_net_hdr vh;
  if (!tap_vnet_hdr_load (vnet_frm, vnet_len, &vh))
    return false;
  uint8_t gso_t = (uint8_t)(vh.gso_type & (uint8_t)~VIRTIO_NET_HDR_GSO_ECN);
  if (gso_t != VIRTIO_NET_HDR_GSO_TCPV4 && gso_t != VIRTIO_NET_HDR_GSO_TCPV6)
    return false;
  if (vh.gso_size == 0)
    return false;
  if ((vh.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) == 0)
    return false;
  if (vh.hdr_len < (uint16_t)(ETH_HLEN + 20U + 20U))
    return false;
  if (vh.hdr_len >= vnet_len)
    return false;
  if (vh.gso_size > 65535U / 4U)
    return false;

  const uint8_t *frm = vnet_frm + VNET_HL;
  size_t frm_len = vnet_len - VNET_HL;
  size_t mac_hl = ETH_HLEN;
  uint16_t eth_t = tap_u16_rd (frm + 12);
  if ((eth_t == 0x8100U || eth_t == 0x88A8U) && frm_len >= ETH_HLEN + 4U + 20U)
    {
      mac_hl = ETH_HLEN + 4U;
      eth_t = tap_u16_rd (frm + 16);
    }

  memset (tso, 0, sizeof (*tso));
  tso->frm = frm;
  tso->frm_len = frm_len;
  tso->mac_hl = mac_hl;
  tso->seg_pl = vh.gso_size;

  if (eth_t == 0x86DDU)
    {
      if (frm_len < mac_hl + 40U + 20U)
        return false;
      const uint8_t *ip6 = frm + mac_hl;
      if (ip6[6] != 6U)
        return false;
      tso->is_v6 = true;
      tso->ip_hl = 40U;
    }
  else if (eth_t == 0x0800U)
    {
      if (frm_len < mac_hl + 20U + 20U)
        return false;
      const uint8_t *ip4 = frm + mac_hl;
      size_t ip_hl = (size_t)((ip4[0] & 0x0fU) * 4U);
      if (ip_hl < 20U || frm_len < mac_hl + ip_hl + 20U)
        return false;
      if (ip4[9] != 6U)
        return false;
      tso->is_v6 = false;
      tso->ip_hl = ip_hl;
    }
  else
    return false;

  tso->tcp_off = mac_hl + tso->ip_hl;
  tso->tcp_hl = (uint8_t)(((frm[tso->tcp_off + 12] >> 4) & 0x0fU) * 4U);
  if (tso->tcp_hl < 20U || tso->tcp_hl > 60U
      || frm_len < tso->tcp_off + tso->tcp_hl)
    return false;
  if (vh.hdr_len != (uint16_t)(tso->tcp_off + tso->tcp_hl))
    return false;
  if (vh.csum_start != tso->tcp_off || vh.csum_offset != 16)
    return false;
  tso->pl_off = tso->tcp_off + tso->tcp_hl;
  if (frm_len <= tso->pl_off)
    return false;
  tso->pl_len = frm_len - tso->pl_off;
  if (tso->pl_len <= tso->seg_pl)
    return false;
  if ((tso->pl_len / tso->seg_pl) > 256U)
    return false;
  tso->tcp_flags = frm[tso->tcp_off + 13];
  tso->seq0 = tap_u32_rd (frm + tso->tcp_off + 4);
  return true;
}


static size_t
tap_gso_seg_stage (const uint8_t *frm, size_t pl_off, size_t pl_pos,
                   size_t pl_len, size_t seg_pl, uint8_t *dst_vnet)
{
  if (pl_pos >= pl_len)
    return 0;
  size_t chunk_len = pl_len - pl_pos;
  if (chunk_len > seg_pl)
    chunk_len = seg_pl;
  memset (dst_vnet, 0, VNET_HL);
  uint8_t *dst = dst_vnet + VNET_HL;
  memcpy (dst, frm, pl_off);
  memcpy (dst + pl_off, frm + pl_off + pl_pos, chunk_len);
  return chunk_len;
}

static bool
tap_tso_seg (TapTso *tso, uint8_t *dst_vnet, size_t *dst_len)
{
  if (!tso || !dst_vnet || !dst_len)
    return false;
  size_t chunk_len = tap_gso_seg_stage (tso->frm, tso->pl_off, tso->pl_pos,
                                        tso->pl_len, tso->seg_pl, dst_vnet);
  if (chunk_len == 0)
    return false;
  bool is_last = (tso->pl_pos + chunk_len) >= tso->pl_len;

  uint8_t *frm = dst_vnet + VNET_HL;

  uint8_t *ip = frm + tso->mac_hl;
  uint8_t *tcp = frm + tso->tcp_off;
  uint32_t seq = tso->seq0 + (uint32_t)tso->pl_pos;
  tap_u32_wr (tcp + 4, seq);
  uint8_t flags = tso->tcp_flags;
  if (!is_last)
    flags &= (uint8_t)~(0x01U | 0x08U | 0x04U);
  if (tso->pl_pos > 0)
    flags &= (uint8_t)~0x80U;
  tcp[13] = flags;

  size_t tcp_len = tso->tcp_hl + chunk_len;
  if (tso->is_v6)
    {
      tap_u16_wr (ip + 4, (uint16_t)tcp_len);
      tap_u16_wr (tcp + 16, tap_l4_part_v6 (ip, 6U, tcp_len));
    }
  else
    {
      uint16_t ip_len = (uint16_t)(tso->ip_hl + tcp_len);
      tap_u16_wr (ip + 2, ip_len);
      ip[10] = 0;
      ip[11] = 0;
      tap_u16_wr (ip + 10, tap_ip4_sum (ip, tso->ip_hl));
      tap_u16_wr (tcp + 16, tap_l4_part_v4 (ip, 6U, tcp_len));
    }
  tap_seg_vnet_csum (dst_vnet, tso->tcp_off, 16);

  *dst_len = VNET_HL + tso->pl_off + chunk_len;
  tso->pl_pos += chunk_len;
  return true;
}

static bool
tap_uso_fit (const uint8_t *vnet_frm, size_t vnet_len, TapUso *uso)
{
  if (!vnet_frm || !uso || vnet_len <= VNET_HL + ETH_HLEN + 20U + 8U)
    return false;
  struct virtio_net_hdr vh;
  if (!tap_vnet_hdr_load (vnet_frm, vnet_len, &vh))
    return false;
  uint8_t gso_t = (uint8_t)(vh.gso_type & (uint8_t)~VIRTIO_NET_HDR_GSO_ECN);
  if (gso_t != VIRTIO_NET_HDR_GSO_UDP && gso_t != VIRTIO_NET_HDR_GSO_UDP_L4)
    return false;
  if (vh.gso_size == 0)
    return false;
  if ((vh.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) == 0)
    return false;
  if (vh.hdr_len < (uint16_t)(ETH_HLEN + 20U + 8U))
    return false;
  if (vh.hdr_len >= vnet_len)
    return false;

  const uint8_t *frm = vnet_frm + VNET_HL;
  size_t frm_len = vnet_len - VNET_HL;
  size_t mac_hl = ETH_HLEN;
  uint16_t eth_t = tap_u16_rd (frm + 12);
  if ((eth_t == 0x8100U || eth_t == 0x88A8U) && frm_len >= ETH_HLEN + 4U + 20U)
    {
      mac_hl = ETH_HLEN + 4U;
      eth_t = tap_u16_rd (frm + 16);
    }

  memset (uso, 0, sizeof (*uso));
  uso->frm = frm;
  uso->frm_len = frm_len;
  uso->mac_hl = mac_hl;
  uso->seg_pl = vh.gso_size;

  if (eth_t == 0x86DDU)
    {
      if (frm_len < mac_hl + 40U + 8U)
        return false;
      const uint8_t *ip6 = frm + mac_hl;
      if (ip6[6] != 17U)
        return false;
      uso->is_v6 = true;
      uso->ip_hl = 40U;
    }
  else if (eth_t == 0x0800U)
    {
      if (frm_len < mac_hl + 20U + 8U)
        return false;
      const uint8_t *ip4 = frm + mac_hl;
      size_t ip_hl = (size_t)((ip4[0] & 0x0fU) * 4U);
      if (ip_hl < 20U || frm_len < mac_hl + ip_hl + 8U)
        return false;
      if (ip4[9] != 17U)
        return false;
      uso->is_v6 = false;
      uso->ip_hl = ip_hl;
    }
  else
    return false;

  uso->udp_off = mac_hl + uso->ip_hl;
  uso->pl_off = uso->udp_off + 8U;
  if (vh.hdr_len != (uint16_t)uso->pl_off)
    return false;
  if (vh.csum_start != uso->udp_off || vh.csum_offset != 6)
    return false;
  if (frm_len <= uso->pl_off || uso->seg_pl == 0)
    return false;
  uso->pl_len = frm_len - uso->pl_off;
  if (uso->pl_len <= uso->seg_pl)
    return false;
  uso->sum_base
      = tap_udp_sum_base (frm + uso->mac_hl, frm + uso->udp_off, uso->is_v6);
  return true;
}

static bool
tap_uso_seg (TapUso *uso, uint8_t *dst_vnet, size_t *dst_len)
{
  if (!uso || !dst_vnet || !dst_len)
    return false;
  size_t chunk_len = tap_gso_seg_stage (uso->frm, uso->pl_off, uso->pl_pos,
                                        uso->pl_len, uso->seg_pl, dst_vnet);
  if (chunk_len == 0)
    return false;

  uint8_t *frm = dst_vnet + VNET_HL;

  uint8_t *ip = frm + uso->mac_hl;
  uint8_t *udp = frm + uso->udp_off;
  uint16_t udp_len = (uint16_t)(8U + chunk_len);
  tap_u16_wr (udp + 4, udp_len);
  if (uso->is_v6)
    tap_u16_wr (ip + 4, udp_len);
  else
    {
      uint16_t ip_len = (uint16_t)(uso->ip_hl + udp_len);
      tap_u16_wr (ip + 2, ip_len);
      ip[10] = 0;
      ip[11] = 0;
      tap_u16_wr (ip + 10, tap_ip4_sum (ip, uso->ip_hl));
    }
  tap_u16_wr (udp + 6, tap_sum_part (uso->sum_base + (uint32_t)udp_len));
  tap_seg_vnet_csum (dst_vnet, uso->udp_off, 6);

  *dst_len = VNET_HL + uso->pl_off + chunk_len;
  uso->pl_pos += chunk_len;
  return true;
}

static bool
tap_tso_seg_zc (TapTso *tso, uint8_t *dst_vnet, size_t *head_len,
                uint8_t **pl, size_t *pl_len)
{
  if (!tso || !dst_vnet || !head_len || !pl || !pl_len)
    return false;
  if (tso->pl_pos >= tso->pl_len)
    return false;
  size_t chunk_len = tso->pl_len - tso->pl_pos;
  if (chunk_len > tso->seg_pl)
    chunk_len = tso->seg_pl;
  bool is_last = (tso->pl_pos + chunk_len) >= tso->pl_len;
  memset (dst_vnet, 0, VNET_HL);
  uint8_t *frm = dst_vnet + VNET_HL;
  memcpy (frm, tso->frm, tso->pl_off);
  uint8_t *ip = frm + tso->mac_hl;
  uint8_t *tcp = frm + tso->tcp_off;
  tap_u32_wr (tcp + 4, tso->seq0 + (uint32_t)tso->pl_pos);
  uint8_t flags = tso->tcp_flags;
  if (!is_last)
    flags &= (uint8_t)~(0x01U | 0x08U | 0x04U);
  if (tso->pl_pos > 0)
    flags &= (uint8_t)~0x80U;
  tcp[13] = flags;
  size_t tcp_len = tso->tcp_hl + chunk_len;
  if (tso->is_v6)
    {
      tap_u16_wr (ip + 4, (uint16_t)tcp_len);
      tap_u16_wr (tcp + 16, tap_l4_part_v6 (ip, 6U, tcp_len));
    }
  else
    {
      tap_u16_wr (ip + 2, (uint16_t)(tso->ip_hl + tcp_len));
      ip[10] = 0;
      ip[11] = 0;
      tap_u16_wr (ip + 10, tap_ip4_sum (ip, tso->ip_hl));
      tap_u16_wr (tcp + 16, tap_l4_part_v4 (ip, 6U, tcp_len));
    }
  tap_seg_vnet_csum (dst_vnet, tso->tcp_off, 16);
  *head_len = VNET_HL + tso->pl_off;
  *pl = (uint8_t *)tso->frm + tso->pl_off + tso->pl_pos;
  *pl_len = chunk_len;
  tso->pl_pos += chunk_len;
  return true;
}

static bool
tap_uso_seg_zc (TapUso *uso, uint8_t *dst_vnet, size_t *head_len,
                uint8_t **pl, size_t *pl_len)
{
  if (!uso || !dst_vnet || !head_len || !pl || !pl_len)
    return false;
  if (uso->pl_pos >= uso->pl_len)
    return false;
  size_t chunk_len = uso->pl_len - uso->pl_pos;
  if (chunk_len > uso->seg_pl)
    chunk_len = uso->seg_pl;
  memset (dst_vnet, 0, VNET_HL);
  uint8_t *frm = dst_vnet + VNET_HL;
  memcpy (frm, uso->frm, uso->pl_off);
  uint8_t *ip = frm + uso->mac_hl;
  uint8_t *udp = frm + uso->udp_off;
  uint16_t udp_len = (uint16_t)(8U + chunk_len);
  tap_u16_wr (udp + 4, udp_len);
  if (uso->is_v6)
    tap_u16_wr (ip + 4, udp_len);
  else
    {
      tap_u16_wr (ip + 2, (uint16_t)(uso->ip_hl + udp_len));
      ip[10] = 0;
      ip[11] = 0;
      tap_u16_wr (ip + 10, tap_ip4_sum (ip, uso->ip_hl));
    }
  tap_u16_wr (udp + 6, tap_sum_part (uso->sum_base + (uint32_t)udp_len));
  tap_seg_vnet_csum (dst_vnet, uso->udp_off, 6);
  *head_len = VNET_HL + uso->pl_off;
  *pl = (uint8_t *)uso->frm + uso->pl_off + uso->pl_pos;
  *pl_len = chunk_len;
  uso->pl_pos += chunk_len;
  return true;
}

static bool
tap_vnet_gso_type (const uint8_t *vnet_frame, size_t vnet_len,
                   uint8_t *out_gso_t)
{
  if (!vnet_frame || vnet_len <= VNET_HL + ETH_HLEN || !out_gso_t)
    return false;
  struct virtio_net_hdr vh;
  if (!tap_vnet_hdr_load (vnet_frame, vnet_len, &vh))
    return false;
  uint8_t gso_t = (uint8_t)(vh.gso_type & (uint8_t)~VIRTIO_NET_HDR_GSO_ECN);
  if (vh.gso_size == 0)
    return false;
  switch (gso_t)
    {
    case VIRTIO_NET_HDR_GSO_TCPV4:
    case VIRTIO_NET_HDR_GSO_TCPV6:
    case VIRTIO_NET_HDR_GSO_UDP:
    case VIRTIO_NET_HDR_GSO_UDP_L4:
      *out_gso_t = gso_t;
      return true;
    default:
      return false;
    }
}

static bool
tap_write_all (int tap_fd, const uint8_t *buf, size_t len)
{
  if (!buf || len == 0)
    return false;
  struct iovec iov = { .iov_base = (void *)buf, .iov_len = len };
  return tap_writev_all (tap_fd, &iov, 1);
}

static bool
tap_gso_write_segments (int tap_fd, const uint8_t *vnet_frame, size_t vnet_len,
                        uint8_t gso_t)
{
  static _Thread_local uint8_t seg_buf[TAP_F_MAX + TAP_HR + TAP_TR];
  size_t seg_len = 0;
  if (gso_t == VIRTIO_NET_HDR_GSO_TCPV4
      || gso_t == VIRTIO_NET_HDR_GSO_TCPV6)
    {
      TapTso tso;
      if (!tap_tso_fit (vnet_frame, vnet_len, &tso))
        return false;
      while (tap_tso_seg (&tso, seg_buf, &seg_len))
        {
          if (!tap_write_all (tap_fd, seg_buf, seg_len))
            return false;
        }
      return true;
    }

  TapUso uso;
  if (!tap_uso_fit (vnet_frame, vnet_len, &uso))
    return false;
  while (tap_uso_seg (&uso, seg_buf, &seg_len))
    {
      if (!tap_write_all (tap_fd, seg_buf, seg_len))
        return false;
    }
  return true;
}

static void
tap_deliver_vnet (int tap_fd, const uint8_t *vnet_frame, size_t vnet_len,
                  bool direct, bool zc)
{
  uint8_t gso_t = 0;
  if (!tap_vnet_gso_type (vnet_frame, vnet_len, &gso_t))
    {
      if (direct)
        {
          gro_fls_all (tap_fd);
          if (!tap_write_all (tap_fd, vnet_frame, vnet_len))
            atomic_fetch_add_explicit (&g_tap_drop_cnt, 1,
                                       memory_order_relaxed);
          return;
        }
      gro_fed (tap_fd, vnet_frame, vnet_len, zc);
      return;
    }

  gro_fls_all (tap_fd);
  bool is_tcp_gso = gso_t == VIRTIO_NET_HDR_GSO_TCPV4
                    || gso_t == VIRTIO_NET_HDR_GSO_TCPV6;
  bool cap = is_tcp_gso ? tap_caps ()->tcp_gso : tap_caps ()->udp_gso;
  if (cap)
    {
      if (!tap_write_all (tap_fd, vnet_frame, vnet_len))
        {
          atomic_fetch_add_explicit (&g_tap_drop_cnt, 1,
                                     memory_order_relaxed);
          fprintf (stderr, "loop: gso write to tap failed\n");
        }
      return;
    }
  if (!tap_gso_write_segments (tap_fd, vnet_frame, vnet_len, gso_t))
    {
      atomic_fetch_add_explicit (&g_tap_drop_cnt, 1, memory_order_relaxed);
      fprintf (stderr, "loop: failed to deliver gso frame to tap\n");
    }
}

static bool
tap_tso_seg_idx (const TapTso *tso_src, int seg_idx, uint8_t *dst_vnet,
                 size_t *dst_len)
{
  if (!tso_src || seg_idx < 0)
    return false;
  TapTso tso = *tso_src;
  tso.pl_pos = (size_t)seg_idx * tso.seg_pl;
  return tap_tso_seg (&tso, dst_vnet, dst_len);
}

static void
tap_tso_par_job_run (TapTsoPar *par)
{
  if (!par)
    return;
  par->ok = false;
  par->msg_cnt = 0;
  for (int seg_idx = par->seg_bgn; seg_idx < par->seg_end; seg_idx++)
    {
      int out_idx = seg_idx - par->seg_bgn;
      if (out_idx < 0 || out_idx >= TAP_TSO_PAR_MAX)
        return;
      if (!par->buf_arr)
        return;
      uint8_t *vnet = par->buf_arr[out_idx] + TAP_HR;
      size_t vnet_len = 0;
      if (!tap_tso_seg_idx (&par->tso, seg_idx, vnet, &vnet_len))
        return;
      par->len_arr[out_idx] = vnet_len;
      if (!par->fast_on)
        continue;
      if (vnet_len > par->max_vnet)
        return;
      if (!tap_data_fast_bld_cnt (&par->key, &par->tx_path,
                                  par->cnt_base + (uint64_t)seg_idx, vnet,
                                  vnet_len, &par->msg_arr[out_idx]))
        return;
    }
  par->msg_cnt = par->seg_end - par->seg_bgn;
  par->ok = true;
}

static void *
tap_tso_par_loop (void *arg)
{
  TapTsoPar *par = arg;
  pthread_mutex_lock (&par->mtx);
  for (;;)
    {
      while (!par->is_busy && !par->stop)
        pthread_cond_wait (&par->cv, &par->mtx);
      if (par->stop)
        {
          pthread_mutex_unlock (&par->mtx);
          return NULL;
        }
      pthread_mutex_unlock (&par->mtx);
      tap_tso_par_job_run (par);
      pthread_mutex_lock (&par->mtx);
      par->is_busy = false;
      pthread_cond_signal (&par->done_cv);
    }
}

static void
tap_tso_par_result_release (void)
{
  pthread_mutex_lock (&g_tso_par.mtx);
  g_tso_par.result_held = false;
  pthread_mutex_unlock (&g_tso_par.mtx);
}

static void
tap_tso_par_boot (void)
{
  long cpu_cnt = sysconf (_SC_NPROCESSORS_ONLN);
  if (cpu_cnt <= 2)
    return;
  memset (&g_tso_par, 0, sizeof (g_tso_par));
  g_tso_par.buf_arr
      = buf_alloc_align (32, sizeof (*g_tso_par.buf_arr) * TAP_TSO_PAR_MAX);
  if (!g_tso_par.buf_arr)
    return;
  if (pthread_mutex_init (&g_tso_par.mtx, NULL) != 0)
    goto fail_buf;
  if (pthread_cond_init (&g_tso_par.cv, NULL) != 0)
    {
      pthread_mutex_destroy (&g_tso_par.mtx);
      goto fail_buf;
    }
  if (pthread_cond_init (&g_tso_par.done_cv, NULL) != 0)
    {
      pthread_cond_destroy (&g_tso_par.cv);
      pthread_mutex_destroy (&g_tso_par.mtx);
      goto fail_buf;
    }
  if (nm_thread_start (&g_tso_par.tid, tap_tso_par_loop, &g_tso_par) != 0)
    {
      pthread_cond_destroy (&g_tso_par.done_cv);
      pthread_cond_destroy (&g_tso_par.cv);
      pthread_mutex_destroy (&g_tso_par.mtx);
      goto fail_buf;
    }
  g_tso_par.is_on = true;
  return;

fail_buf:
  free (g_tso_par.buf_arr);
  g_tso_par.buf_arr = NULL;
}

static int
tap_tso_tx_par (Udp *udp, Cry *cry_ctx, Rt *rt, const Cfg *cfg, uint64_t sid,
                uint64_t now, const TapTso *tso, const TapTxPath *tx_path,
                uint8_t frag_bufs[BATCH_MAX][UDP_PL_MAX + TAP_HR],
                UdpMsg batch_arr[BATCH_MAX], int *bc, TapFast fast_path[256],
                uint64_t *l_nh_ts,
                uint8_t local_bufs[TAP_TSO_PAR_MAX][TAP_F_MAX + TAP_HR + TAP_TR])
{
  pthread_once (&g_tso_par_once, tap_tso_par_boot);
  if (!g_tso_par.is_on || !udp || !cry_ctx || !rt || !cfg || !tso || !tx_path
      || !tx_path->is_val || tx_path->type == RT_NONE || tx_path->use_tcp)
    return 0;
  uint16_t max_vnet = tx_path->vnet_cap;
  int seg_cnt = (int)((tso->pl_len + tso->seg_pl - 1U) / tso->seg_pl);
  if (seg_cnt < TAP_TSO_PAR_MIN || seg_cnt > (TAP_TSO_PAR_MAX * 2))
    return 0;
  int mid = seg_cnt / 2;
  int tail_cnt = seg_cnt - mid;
  if (mid <= 0 || mid > TAP_TSO_PAR_MAX || tail_cnt <= 0
      || tail_cnt > TAP_TSO_PAR_MAX)
    return 0;

  bool par_fast = max_vnet > 0 && tso->seg_pl <= max_vnet;
  CryKey key;
  (void)cry_tx_key_get (cry_ctx,
                        MAC_IS_VAL (tx_path->tx_mac) ? tx_path->tx_mac : NULL,
                        &key);
  pthread_mutex_lock (&g_tso_par.mtx);
  if (g_tso_par.is_busy || g_tso_par.result_held)
    {
      pthread_mutex_unlock (&g_tso_par.mtx);
      cry_key_clr (&key);
      return 0;
    }
  uint64_t cnt_base = par_fast ? cry_cnt_take (cry_ctx, (uint64_t)seg_cnt) : 0;
  g_tso_par.tso = *tso;
  g_tso_par.cry_ctx = cry_ctx;
  g_tso_par.key = key;
  g_tso_par.tx_path = *tx_path;
  g_tso_par.cnt_base = cnt_base;
  g_tso_par.max_vnet = max_vnet;
  g_tso_par.fast_on = par_fast;
  g_tso_par.seg_bgn = mid;
  g_tso_par.seg_end = seg_cnt;
  g_tso_par.ok = false;
  g_tso_par.msg_cnt = 0;
  g_tso_par.is_busy = true;
  pthread_cond_signal (&g_tso_par.cv);
  pthread_mutex_unlock (&g_tso_par.mtx);

  TapTso tso_head = *tso;
  int head_cnt = 0;
  size_t tso_len = 0;
  bool head_ok = true;
  while (head_cnt < mid
         && tap_tso_seg (&tso_head, local_bufs[head_cnt] + TAP_HR, &tso_len))
    {
      if (par_fast)
        {
          if (!tap_data_fast_cnt (udp, &key, tx_path, now,
                                  cnt_base + (uint64_t)head_cnt,
                                  local_bufs[head_cnt] + TAP_HR, tso_len,
                                  batch_arr, bc))
            {
              head_ok = false;
              break;
            }
        }
      else if (max_vnet > 0 && tso_len <= max_vnet)
        {
          if (!tap_data_fast (udp, cry_ctx, &key, tx_path, now,
                              local_bufs[head_cnt] + TAP_HR, tso_len,
                              batch_arr, bc))
            {
              head_ok = false;
              break;
            }
        }
      else if (!tap_data_tx (udp, cry_ctx, rt, cfg, sid, now,
                             local_bufs[head_cnt] + TAP_HR, tso_len, frag_bufs,
                             batch_arr, bc, fast_path, l_nh_ts, tx_path, false,
                             false, false))
        {
          head_ok = false;
          break;
        }
      head_cnt++;
    }

  pthread_mutex_lock (&g_tso_par.mtx);
  while (g_tso_par.is_busy)
    pthread_cond_wait (&g_tso_par.done_cv, &g_tso_par.mtx);
  bool worker_ok = g_tso_par.ok;

  if (!worker_ok || !head_ok || head_cnt != mid)
    {
      pthread_mutex_unlock (&g_tso_par.mtx);
      { cry_key_clr (&key); cry_key_clr (&g_tso_par.key); return -1; }
    }
  g_tso_par.result_held = true;
  pthread_mutex_unlock (&g_tso_par.mtx);
  if (par_fast)
    {
      if (g_tso_par.msg_cnt != tail_cnt)
        {
          tap_tso_par_result_release ();
          { cry_key_clr (&key); cry_key_clr (&g_tso_par.key); return -1; }
        }
      for (int i = 0; i < tail_cnt; i++)
        {
          if (!tap_msg_add (udp, &g_tso_par.msg_arr[i], now, batch_arr, bc))
            {
              tap_tso_par_result_release ();
              { cry_key_clr (&key); cry_key_clr (&g_tso_par.key); return -1; }
            }
        }
      tap_tso_par_result_release ();
      { cry_key_clr (&key); cry_key_clr (&g_tso_par.key); return 1; }
    }
  for (int i = 0; i < tail_cnt; i++)
    {
      if (max_vnet > 0 && g_tso_par.len_arr[i] <= max_vnet)
        {
          if (!tap_data_fast (udp, cry_ctx, &key, tx_path, now,
                              g_tso_par.buf_arr[i] + TAP_HR,
                              g_tso_par.len_arr[i], batch_arr, bc))
            {
              tap_tso_par_result_release ();
              { cry_key_clr (&key); cry_key_clr (&g_tso_par.key); return -1; }
            }
        }
      else if (!tap_data_tx (udp, cry_ctx, rt, cfg, sid, now,
                             g_tso_par.buf_arr[i] + TAP_HR,
                             g_tso_par.len_arr[i], frag_bufs, batch_arr, bc,
                             fast_path, l_nh_ts, tx_path, false, false,
                             false))
        {
          tap_tso_par_result_release ();
          { cry_key_clr (&key); cry_key_clr (&g_tso_par.key); return -1; }
        }
    }
  tap_tso_par_result_release ();
  { cry_key_clr (&key); cry_key_clr (&g_tso_par.key); return 1; }
}


static bool
tap_batch_fls (Udp *udp, UdpMsg batch_arr[BATCH_MAX], int *bc, const char *msg)
{
  if (!udp || !batch_arr || !bc || *bc <= 0)
    return true;
  int tx_rc = udp_tx_arr (udp, batch_arr, *bc);
  if (tx_rc < 0)
    fprintf (stderr, "%s\n", msg);
  *bc = 0;
  return tx_rc >= 0;
}

static bool
tap_msg_add (Udp *udp, const UdpMsg *msg, uint64_t now,
             UdpMsg batch_arr[BATCH_MAX], int *bc)
{
  if (!udp || !msg || !batch_arr || !bc)
    return false;
  if (*bc >= BATCH_MAX
      && !tap_batch_fls (udp, batch_arr, bc,
                         "udp: batch send failed before enqueue tso data"))
    return false;
  batch_arr[*bc] = *msg;
  (*bc)++;
  if (*bc >= BATCH_MAX - 2
      && !tap_batch_fls (udp, batch_arr, bc,
                         "udp: batch send failed during tso fast flush"))
    return false;
  return true;
}

static bool
tap_data_fast_bld_cnt (const CryKey *key, const TapTxPath *tx_path,
                       uint64_t cnt, uint8_t *vnet_frame, size_t vnet_len,
                       UdpMsg *msg)
{
  if (!key || !key->is_val || !tx_path || !tx_path->is_val
      || tx_path->type == RT_NONE || tx_path->use_tcp || !vnet_frame
      || !msg)
    return false;
  size_t out_len = 0;
  uint8_t *out_ptr = data_bld_zc_cnt_key (key, vnet_frame, vnet_len,
                                          tx_path->rel_f, ADV_PATH_MAX, cnt,
                                          &out_len);
  if (!out_ptr || out_len == 0)
    return false;
  memcpy (msg->dst_ip, tx_path->tx_ip, 16);
  msg->dst_port = tx_path->tx_port;
  msg->data = out_ptr;
  msg->data_len = out_len;
  msg->data2 = NULL;
  msg->data2_len = 0;
  return true;
}

static bool
tap_data_fast_cnt (Udp *udp, const CryKey *key, const TapTxPath *tx_path,
                   uint64_t now, uint64_t cnt, uint8_t *vnet_frame,
                   size_t vnet_len, UdpMsg batch_arr[BATCH_MAX], int *bc)
{
  if (!udp || !batch_arr || !bc)
    return false;
  UdpMsg msg;
  if (!tap_data_fast_bld_cnt (key, tx_path, cnt, vnet_frame, vnet_len, &msg))
    return false;
  return tap_msg_add (udp, &msg, now, batch_arr, bc);
}

static bool
tap_data_fast (Udp *udp, Cry *cry_ctx, const CryKey *key,
               const TapTxPath *tx_path, uint64_t now, uint8_t *vnet_frame,
               size_t vnet_len, UdpMsg batch_arr[BATCH_MAX], int *bc)
{
  return tap_data_fast_cnt (udp, key, tx_path, now, cry_cnt_take (cry_ctx, 1),
                            vnet_frame, vnet_len, batch_arr, bc);
}

static void
frame_l3_info_get (const uint8_t *frame_pkt, size_t frame_len, size_t *l3_off,
                   uint16_t *eth_type)
{
  if (!l3_off || !eth_type)
    return;
  *l3_off = ETH_HLEN;
  *eth_type = 0;
  if (!frame_pkt || frame_len < ETH_HLEN)
    return;
  *eth_type = (uint16_t)(((uint16_t)frame_pkt[12] << 8) | frame_pkt[13]);
  if ((*eth_type == 0x8100U || *eth_type == 0x88A8U)
      && frame_len >= ETH_HLEN + 4U + 20U)
    {
      *eth_type = (uint16_t)(((uint16_t)frame_pkt[16] << 8) | frame_pkt[17]);
      *l3_off = ETH_HLEN + 4U;
    }
}

static uint8_t
frame_l4_proto_get (const uint8_t *frame_pkt, size_t frame_len, size_t l3_off,
                    uint16_t eth_type)
{
  if (!frame_pkt || frame_len <= l3_off)
    return 0;
  if (eth_type == ETH_P_IP)
    {
      if (frame_len < l3_off + 20U)
        return 0;
      uint8_t ihl = (uint8_t)((frame_pkt[l3_off] & 0x0fU) * 4U);
      if (ihl < 20U || frame_len < l3_off + ihl)
        return 0;
      return frame_pkt[l3_off + 9U];
    }
  if (eth_type == ETH_P_IPV6)
    {
      if (frame_len < l3_off + 40U)
        return 0;
      return frame_pkt[l3_off + 6U];
    }
  return 0;
}

static uint32_t
tap_flow_hash_mix (uint32_t h, const uint8_t *buf, size_t len)
{
  for (size_t i = 0; i < len; i++)
    {
      h ^= buf[i];
      h *= 16777619U;
    }
  return h;
}

static uint32_t
tap_flow_hash_get (const uint8_t *frame_pkt, size_t frame_len, size_t l3_off,
                   uint16_t eth_type)
{
  if (!frame_pkt || frame_len <= l3_off)
    return 0;
  uint32_t h = 2166136261U;
  if (eth_type == ETH_P_IP)
    {
      if (frame_len < l3_off + 20U)
        return 0;
      const uint8_t *ip4 = frame_pkt + l3_off;
      uint8_t ihl = (uint8_t)((ip4[0] & 0x0fU) * 4U);
      if (ihl < 20U || frame_len < l3_off + ihl)
        return 0;
      uint8_t proto = ip4[9];
      h = tap_flow_hash_mix (h, ip4 + 12, 8);
      h = tap_flow_hash_mix (h, &proto, 1);
      if ((proto == IPPROTO_TCP || proto == IPPROTO_UDP)
          && frame_len >= l3_off + ihl + 4U)
        h = tap_flow_hash_mix (h, ip4 + ihl, 4);
      return h != 0 ? h : 1U;
    }
  if (eth_type == ETH_P_IPV6)
    {
      if (frame_len < l3_off + 40U)
        return 0;
      const uint8_t *ip6 = frame_pkt + l3_off;
      uint8_t proto = ip6[6];
      h = tap_flow_hash_mix (h, ip6 + 8, 32);
      h = tap_flow_hash_mix (h, &proto, 1);
      if ((proto == IPPROTO_TCP || proto == IPPROTO_UDP)
          && frame_len >= l3_off + 40U + 4U)
        h = tap_flow_hash_mix (h, ip6 + 40U, 4);
      return h != 0 ? h : 1U;
    }
  return 0;
}

static bool
tap_tx_use_tcp (const Rt *rt, const Cfg *cfg, const uint8_t ip[16],
                uint16_t port)
{
  if (!cfg || !ip || port == 0)
    return false;
  return cfg_tp_pick (cfg, rt_ep_tp_mask (rt, ip, port)) == TP_PROTO_TCP;
}

static RtDecT
tap_tx_path_for_key (Rt *rt, const Cfg *cfg, uint64_t now,
                     const uint8_t key[16], TapFast fast_path[256],
                     TapTxPath *tx_path)
{
  memset (tx_path, 0, sizeof (*tx_path));
  tx_path->is_val = true;
  tx_path->type = RT_NONE;
  memcpy (tx_path->rt_key, key, 6);

  int fp_idx = (int)((tx_path->rt_key[2] ^ tx_path->rt_key[3]
                      ^ tx_path->rt_key[4] ^ tx_path->rt_key[5])
                     & 0xff);
  if (fast_path[fp_idx].is_val && now <= fast_path[fp_idx].val_ts
      && memcmp (fast_path[fp_idx].dest_mac, tx_path->rt_key, 6) == 0)
    {
      *tx_path = fast_path[fp_idx].tx_path;
      return tx_path->type;
    }
  RtDec dec;
  memset (&dec, 0, sizeof (dec));
  if (memcmp (tx_path->rt_key, cfg->mac, 6) == 0)
    {
      dec.type = RT_NONE;
    }
  else
    {
      Re dir;
      if (cfg->p2p && rt_dir_fnd (rt, tx_path->rt_key, &dir))
        {
          dec.type = RT_DIR;
          memcpy (dec.dir.ip, dir.ep_ip, 16);
          dec.dir.port = dir.ep_port;
        }
      else
        {
          dec = rt_sel (rt, tx_path->rt_key, cfg->p2p);
        }
    }

  tx_path->type = dec.type;
  if (dec.type == RT_NONE)
    return tx_path->type;
  if (dec.type == RT_DIR)
    {
      memcpy (tx_path->tx_ip, dec.dir.ip, 16);
      tx_path->tx_port = dec.dir.port;
      memcpy (tx_path->tx_mac, tx_path->rt_key, 6);
    }
  else if (dec.type == RT_VP)
    {
      uint8_t gw_ip[16];
      uint16_t gw_port = 0;
      if (!rt_gw_fnd (rt, cfg->mac, !cfg->p2p, gw_ip, &gw_port))
        {
          tx_path->type = RT_NONE;
          return tx_path->type;
        }
      memcpy (tx_path->tx_ip, gw_ip, 16);
      tx_path->tx_port = gw_port;
      tx_path->rel_f = 1;
      (void)rt_ep_peer_mac (rt, tx_path->tx_ip, tx_path->tx_port,
                            tx_path->tx_mac);
    }
  else if (dec.type == RT_REL)
    {
      memcpy (tx_path->tx_ip, dec.rel.relay_ip, 16);
      tx_path->tx_port = dec.rel.relay_port;
      tx_path->rel_f = 1;
      memcpy (tx_path->tx_mac, dec.rel.relay_mac, 6);
    }
  if (tx_path->tx_port == 0)
    {
      tx_path->type = RT_NONE;
      fast_path[fp_idx].is_val = false;
      return tx_path->type;
    }
  tx_path->use_tcp = tap_tx_use_tcp (rt, cfg, tx_path->tx_ip, tx_path->tx_port);
  tx_path->pmtu = rt_mtu (rt, &dec);
  tx_path->vnet_cap = tx_path->use_tcp
                        ? tp_vnet_cap_get ()
                        : tnl_vnet_cap_get (tx_path->pmtu, tx_path->tx_ip);
  memcpy (fast_path[fp_idx].dest_mac, tx_path->rt_key, 6);
  fast_path[fp_idx].tx_path = *tx_path;
  fast_path[fp_idx].val_ts = now + TAP_FP_TTL_MS;
  fast_path[fp_idx].is_val = true;
  return tx_path->type;
}

static bool
tap_tx_path_fit (Rt *rt, const Cfg *cfg, uint64_t now, const uint8_t *frame_pkt,
                 TapFast fast_path[256], uint64_t *l_nh_ts, TapTxPath *tx_path)
{
  if (!rt || !cfg || !frame_pkt || !tx_path)
    return false;
  memset (tx_path, 0, sizeof (*tx_path));
  tx_path->is_val = true;
  tx_path->type = RT_NONE;
  if ((frame_pkt[0] & 0x01U) != 0U)
    return false;

  uint8_t key[16];
  if (!rt_key_get (frame_pkt, cfg->mac, key))
    {
      if (l_nh_ts && now - *l_nh_ts >= 2000ULL)
        {
          fprintf (stderr,
                   "routing: unresolved next-hop for dst-mac "
                   "%02x:%02x:%02x:%02x:%02x:%02x\n",
                   frame_pkt[0], frame_pkt[1], frame_pkt[2], frame_pkt[3],
                   frame_pkt[4], frame_pkt[5]);
          *l_nh_ts = now;
        }
      return true;
    }
  (void)tap_tx_path_for_key (rt, cfg, now, key, fast_path, tx_path);
  return true;
}

static void
tap_rel_pulse (Udp *udp, Cry *cry_ctx, Rt *rt, const Cfg *cfg, uint64_t now,
               uint64_t sid, const TapTxPath *tx_path)
{
  if (!udp || !cry_ctx || !rt || !cfg || !tx_path)
    return;
  if (!cfg->p2p || tx_path->type != RT_REL)
    return;
  Re *hp_re = rt_re_fnd (rt, tx_path->rt_key);
  if (hp_re)
    pulse_tx (udp, cry_ctx, rt, cfg, hp_re, now, sid, true);
  for (uint32_t i = 0; i < rt->cnt; i++)
    {
      Re *re = &rt->re_arr[i];
      if (re == hp_re)
        continue;
      if (re->r2d != 0)
        continue;
      if (memcmp (re->mac, tx_path->rt_key, 6) != 0)
        continue;
      if (re->state == RT_DED || re->ep_port == 0)
        continue;
      pulse_tx (udp, cry_ctx, rt, cfg, re, now, sid, false);
    }
}

static void
tap_tx_mark (Rt *rt, uint64_t now, const TapTxPath *tx_path)
{
  if (!rt || !tx_path || !tx_path->is_val || tx_path->type == RT_NONE
      || tx_path->tx_port == 0)
    return;
  rt_tx_ack (rt, tx_path->tx_ip, tx_path->tx_port, now);
}

static bool tap_data_tx_uni (Udp *udp, Cry *cry_ctx, Rt *rt, const Cfg *cfg,
                             uint64_t sid, uint64_t now, uint8_t *vnet_frame,
                             size_t vnet_len,
                             uint8_t frag_bufs[BATCH_MAX][UDP_PL_MAX + TAP_HR],
                             UdpMsg batch_arr[BATCH_MAX], int *bc,
                             TapFast fast_path[256], uint64_t *l_nh_ts,
                             const TapTxPath *tx_path, bool pulse_apply,
                             bool tx_ack_apply, bool mss_apply);

static bool
tap_data_tx (Udp *udp, Cry *cry_ctx, Rt *rt, const Cfg *cfg, uint64_t sid,
             uint64_t now, uint8_t *vnet_frame, size_t vnet_len,
             uint8_t frag_bufs[BATCH_MAX][UDP_PL_MAX + TAP_HR],
             UdpMsg batch_arr[BATCH_MAX], int *bc, TapFast fast_path[256],
             uint64_t *l_nh_ts, const TapTxPath *tx_path, bool pulse_apply,
             bool tx_ack_apply, bool mss_apply)
{
  TapRun *tap_run = tap_run_get ();
  if (!tap_run)
    return false;
  uint8_t *frame_pkt = vnet_frame + VNET_HL;
  const uint8_t *dst_mac = frame_pkt;
  if ((dst_mac[0] & 0x01U) == 0U)
    return tap_data_tx_uni (udp, cry_ctx, rt, cfg, sid, now, vnet_frame,
                            vnet_len, frag_bufs, batch_arr, bc, fast_path,
                            l_nh_ts, tx_path, pulse_apply, tx_ack_apply,
                            mss_apply);
  static const uint8_t z_mac[6] = { 0 };
  size_t flood_need = (rt->cnt > 0) ? (size_t)rt->cnt : 1U;
  if (!loop_arr_rsv ((void **)&tap_run->flood_mac, &tap_run->flood_mac_cap,
                     flood_need, sizeof (*tap_run->flood_mac)))
    return false;
  uint8_t (*uniq_mac)[6] = tap_run->flood_mac;
  int u_cnt = 0;
  for (uint32_t ri = 0; ri < rt->cnt; ri++)
    {
      Re *re = &rt->re_arr[ri];
      if (re->state != RT_ACT)
        continue;
      if (memcmp (re->mac, z_mac, 6) == 0)
        continue;
      if (memcmp (re->mac, cfg->mac, 6) == 0)
        continue;
      bool is_dup = false;
      for (int u = 0; u < u_cnt; u++)
        {
          if (memcmp (uniq_mac[u], re->mac, 6) == 0)
            {
              is_dup = true;
              break;
            }
        }
      if (!is_dup)
        memcpy (uniq_mac[u_cnt++], re->mac, 6);
    }
  for (int u = 0; u < u_cnt; u++)
    {
      TapTxPath path;
      if (tap_tx_path_for_key (rt, cfg, now, uniq_mac[u], fast_path,
                               &path)
          == RT_NONE)
        continue;
      uint8_t *copy = tap_run->flood_frm[0] + TAP_HR;
      memcpy (copy, vnet_frame, vnet_len);
      int bc0 = *bc;
      if (!tap_data_tx_uni (udp, cry_ctx, rt, cfg, sid, now, copy, vnet_len,
                            frag_bufs, batch_arr, bc, fast_path, l_nh_ts,
                            &path, pulse_apply, tx_ack_apply, mss_apply))
        return false;
      if (*bc > bc0
          && !tap_batch_fls (udp, batch_arr, bc,
                             "udp: batch send failed during flood flush"))
        return false;
    }
  return true;
}

static bool
tap_data_tx_uni (Udp *udp, Cry *cry_ctx, Rt *rt, const Cfg *cfg, uint64_t sid,
             uint64_t now, uint8_t *vnet_frame, size_t vnet_len,
             uint8_t frag_bufs[BATCH_MAX][UDP_PL_MAX + TAP_HR],
             UdpMsg batch_arr[BATCH_MAX], int *bc, TapFast fast_path[256],
             uint64_t *l_nh_ts, const TapTxPath *tx_path, bool pulse_apply,
             bool tx_ack_apply, bool mss_apply)
{
  TapRun *tap_run = tap_run_get ();
  if (!tap_run)
    return false;
  uint8_t *frame_pkt = vnet_frame + VNET_HL;
  size_t frame_len = vnet_len - VNET_HL;

  TapTxPath tx_path_lcl;
  if (tx_path && tx_path->is_val)
    {
      tx_path_lcl = *tx_path;
    }
  else if (!tap_tx_path_fit (rt, cfg, now, frame_pkt, fast_path, l_nh_ts,
                             &tx_path_lcl))
    {
      return true;
    }
  if (tx_path_lcl.type == RT_NONE)
    {
      if (!mac_is_z (tx_path_lcl.rt_key))
        fwd_noroute_note (tx_path_lcl.rt_key);
      return true;
    }

  CryKey key;
  (void)cry_tx_key_get (cry_ctx,
                        MAC_IS_VAL (tx_path_lcl.tx_mac) ? tx_path_lcl.tx_mac
                                                        : NULL,
                        &key);
  const uint8_t *tx_ip = tx_path_lcl.tx_ip;
  uint16_t tx_port = tx_path_lcl.tx_port;
  uint8_t rel_f = tx_path_lcl.rel_f;
  const uint8_t *rel_dst_mac = (rel_f != 0) ? tx_path_lcl.rt_key : NULL;
  uint16_t pmtu = tx_path_lcl.pmtu;
  uint16_t max_vnet = tx_path_lcl.vnet_cap;
  size_t l3_off = ETH_HLEN;
  uint16_t eth_type = 0;
  frame_l3_info_get (frame_pkt, frame_len, &l3_off, &eth_type);
  uint32_t flow_hash = tx_path_lcl.use_tcp
                         ? tap_flow_hash_get (frame_pkt, frame_len, l3_off,
                                               eth_type)
                         : 0;
  if (tx_path_lcl.use_tcp
      && frame_l4_proto_get (frame_pkt, frame_len, l3_off, eth_type)
             == IPPROTO_UDP
      && tp_w_want ())
    { cry_key_clr (&key); return true; }
  if (!tx_path_lcl.use_tcp && mss_apply
      && (eth_type == 0x0800U || eth_type == 0x86DDU)
      && frame_len > l3_off)
    {
      uint16_t max_in_l3 = tnl_inner_l3_cap_get (max_vnet, l3_off);
      if (max_in_l3 >= 88U)
        mss_clp (frame_pkt + l3_off, frame_len - l3_off, max_in_l3);
    }
  size_t chunk_max = tx_path_lcl.use_tcp
                       ? pkt_frag_pl_cap_get (rel_f != 0)
                       : tnl_frag_pl_cap_get (max_vnet, rel_f != 0);
  if (chunk_max == 0)
    {
      static uint64_t l_cr_ts = 0;
      uint16_t oip_oh = is_ip_v4m (tx_ip) ? 20U : 40U;
      if (now >= l_cr_ts + 1000ULL)
        {
          fprintf (stderr,
                   "main: physical mtu %u too small for tunnel overhead %u\n",
                   (unsigned)pmtu,
                   (unsigned)(oip_oh + 8U + PKT_HDR_SZ + sizeof (FragHdr)
                              + ((rel_f != 0) ? 6U : 0U)));
          l_cr_ts = now;
        }
      { cry_key_clr (&key); return true; }
    }
  bool is_tiny = false;
  if ((eth_type == 0x0800U || eth_type == 0x86DDU) && frame_len > l3_off)
    {
      is_tiny = (chunk_max < 64U)
                && is_tcp_syn (frame_pkt + l3_off, frame_len - l3_off);
    }
  size_t meta_len = pkt_vnet_meta_len (vnet_frame, vnet_len);
  if (!is_tiny
      && __builtin_expect (meta_len != 0
                               && vnet_len + meta_len - 1U
                                      <= (size_t)max_vnet,
                           1))
    {
      size_t out_len;
      uint8_t *out_ptr
          = data_bld_zc_cnt_key (&key, vnet_frame, vnet_len, rel_f,
                                 ADV_PATH_MAX, cry_cnt_take (cry_ctx, 1),
                                 &out_len);
      if (!out_ptr || out_len == 0)
        { cry_key_clr (&key); return true; }
      if (tx_path_lcl.use_tcp)
        {
          if (tp_send_flow (udp, rt, cfg, tx_ip, tx_port, out_ptr, out_len,
                            flow_hash))
            {
              if (tx_ack_apply)
                rt_tx_ack (rt, tx_ip, tx_port, now);
            }
          else
            {
              { cry_key_clr (&key); return false; }
            }
        }
      else
        {
          if (*bc >= BATCH_MAX
              && !tap_batch_fls (udp, batch_arr, bc,
                                 "udp: batch send failed before enqueue data"))
            { cry_key_clr (&key); return false; }
          memcpy (batch_arr[*bc].dst_ip, tx_ip, 16);
          batch_arr[*bc].dst_port = tx_port;
          batch_arr[*bc].data = out_ptr;
          batch_arr[*bc].data_len = out_len;
          batch_arr[*bc].data2 = NULL;
          batch_arr[*bc].data2_len = 0;
          (*bc)++;
          if (tx_ack_apply)
            rt_tx_ack (rt, tx_ip, tx_port, now);
        }
    }
  else
    {
      size_t frag_vnet_max = frag_vnet_len_max (chunk_max);
      if (frag_vnet_max == 0 || vnet_len > frag_vnet_max)
        { cry_key_clr (&key); return false; }
      uint32_t msg_id = g_frag_mid++;
      if (g_frag_mid == 0)
        g_frag_mid = 1;
      size_t off = 0;
      while (off < vnet_len)
        {
          if (!tx_path_lcl.use_tcp && *bc + 1 > 64
              && !tap_batch_fls (udp, batch_arr, bc,
                                 "udp: batch send failed during frag flush"))
            { cry_key_clr (&key); return false; }
          size_t chunk_len = vnet_len - off;
          if (chunk_len > chunk_max)
            chunk_len = chunk_max;
          if ((off + chunk_len) < vnet_len)
            chunk_len &= ~(size_t)(FRAG_OFF_UNIT - 1U);
          if (chunk_len == 0)
            { cry_key_clr (&key); return false; }
          uint8_t *chunk_dst1
              = frag_bufs[tx_path_lcl.use_tcp ? 0 : *bc] + TAP_HR + PKT_HDR_SZ
                                + sizeof (FragHdr) + ((rel_f != 0) ? 6U : 0U);
          memcpy (chunk_dst1, vnet_frame + off, chunk_len);
          size_t out_len = 0;
          bool mf = (off + chunk_len) < vnet_len;
          uint8_t *out_ptr = frag_bld_zc_key (cry_ctx, &key, chunk_dst1,
                                              chunk_len, msg_id, off, mf,
                                              rel_f,
                                              (rel_f != 0) ? rel_dst_mac
                                                           : NULL,
                                              ADV_PATH_MAX, &out_len);
          if (!out_ptr || out_len == 0)
            { cry_key_clr (&key); return false; }
          if (tx_path_lcl.use_tcp)
            {
              if (tp_send_flow (udp, rt, cfg, tx_ip, tx_port, out_ptr,
                                out_len, flow_hash))
                {
                  if (tx_ack_apply)
                    rt_tx_ack (rt, tx_ip, tx_port, now);
                }
              else
                {
                  { cry_key_clr (&key); return false; }
                }
            }
          else
            {
              memcpy (batch_arr[*bc].dst_ip, tx_ip, 16);
              batch_arr[*bc].dst_port = tx_port;
              batch_arr[*bc].data = out_ptr;
              batch_arr[*bc].data_len = out_len;
              batch_arr[*bc].data2 = NULL;
              batch_arr[*bc].data2_len = 0;
              (*bc)++;
              if (tx_ack_apply)
                rt_tx_ack (rt, tx_ip, tx_port, now);
            }
          off += chunk_len;
        }
    }
  if (pulse_apply)
    tap_rel_pulse (udp, cry_ctx, rt, cfg, now, sid, &tx_path_lcl);
  if (*bc >= BATCH_MAX - 2
      && !tap_batch_fls (udp, batch_arr, bc,
                         "udp: batch send failed during near-full flush"))
    { cry_key_clr (&key); return false; }
  { cry_key_clr (&key); return true; }
}

static bool
tap_pkt_tx (int tap_fd, Udp *udp, Cry *cry_ctx, Rt *rt, const Cfg *cfg,
            uint64_t sid, uint64_t now, uint8_t *vnet_frame, size_t vnet_len,
            uint8_t frag_bufs[BATCH_MAX][UDP_PL_MAX + TAP_HR],
            UdpMsg batch_arr[BATCH_MAX], int *bc, TapFast fast_path[256],
            uint64_t *l_nh_ts)
{
  uint8_t *frame_pkt = vnet_frame + VNET_HL;
  size_t frame_len = vnet_len - VNET_HL;
  (void)tap_fd;
  if (frame_len < ETH_HLEN)
    return true;
  if (memcmp (frame_pkt + 6, cfg->mac, 6) != 0)
    return true;
  return tap_data_tx (udp, cry_ctx, rt, cfg, sid, now, vnet_frame, vnet_len,
                      frag_bufs, batch_arr, bc, fast_path, l_nh_ts, NULL, true,
                      true, true);
}


typedef bool (*TapSegFn) (void *st, uint8_t *dst_vnet, size_t *head_len,
                          uint8_t **pl, size_t *pl_len);

static bool
tso_seg_adp (void *st, uint8_t *dst_vnet, size_t *head_len, uint8_t **pl,
             size_t *pl_len)
{
  return tap_tso_seg_zc ((TapTso *)st, dst_vnet, head_len, pl, pl_len);
}

static bool
uso_seg_adp (void *st, uint8_t *dst_vnet, size_t *head_len, uint8_t **pl,
             size_t *pl_len)
{
  return tap_uso_seg_zc ((TapUso *)st, dst_vnet, head_len, pl, pl_len);
}

static bool
tap_gso_tx_tail (Udp *udp, Cry *cry_ctx, Rt *rt, const Cfg *cfg, uint64_t sid,
                 uint64_t now, TapRun *tap_run, const TapTxPath *tx_path,
                 const char *fls_msg)
{
  if (tap_run->bc > 0
      && !tap_batch_fls (udp, tap_run->batch_arr, &tap_run->bc, fls_msg))
    return false;
  if (!tx_path->use_tcp)
    tap_tx_mark (rt, now, tx_path);
  tap_rel_pulse (udp, cry_ctx, rt, cfg, now, sid, tx_path);
  return true;
}

static bool
tap_gso_grp_fls (Udp *udp, Cry *cry_ctx, const CryKey *key,
                 const TapTxPath *tx_path, uint64_t now, uint8_t *grp_head[4],
                 size_t grp_hlen[4], uint8_t *grp_pl[4], size_t grp_plen[4],
                 int grp_cnt, UdpMsg batch_arr[BATCH_MAX], int *bc)
{
  if (grp_cnt == 4)
    {
      uint64_t cnt[4];
      uint8_t *out_ptr[4];
      size_t out_len[4];
      uint64_t base = cry_cnt_take (cry_ctx, 4);
      for (int j = 0; j < 4; j++)
        cnt[j] = base + (uint64_t)j;
      if (!data_bld_seg_key4 (key, grp_head, grp_hlen, grp_pl, grp_plen,
                              tx_path->rel_f, ADV_PATH_MAX, cnt, out_ptr,
                              out_len))
        return false;
      for (int j = 0; j < 4; j++)
        {
          UdpMsg msg;
          memcpy (msg.dst_ip, tx_path->tx_ip, 16);
          msg.dst_port = tx_path->tx_port;
          msg.data = out_ptr[j];
          msg.data_len = out_len[j];
          msg.data2 = grp_pl[j];
          msg.data2_len = grp_plen[j];
          if (!tap_msg_add (udp, &msg, now, batch_arr, bc))
            return false;
        }
      return true;
    }
  for (int j = 0; j < grp_cnt; j++)
    {
      uint8_t *out_ptr = NULL;
      size_t out_len = 0;
      if (!data_bld_seg_key (key, grp_head[j], grp_hlen[j], grp_pl[j],
                             grp_plen[j], tx_path->rel_f, ADV_PATH_MAX,
                             cry_cnt_take (cry_ctx, 1), &out_ptr, &out_len))
        return false;
      UdpMsg msg;
      memcpy (msg.dst_ip, tx_path->tx_ip, 16);
      msg.dst_port = tx_path->tx_port;
      msg.data = out_ptr;
      msg.data_len = out_len;
      msg.data2 = grp_pl[j];
      msg.data2_len = grp_plen[j];
      if (!tap_msg_add (udp, &msg, now, batch_arr, bc))
        return false;
    }
  return true;
}

static bool
tap_gso_tx_segs (Udp *udp, Cry *cry_ctx, Rt *rt, const Cfg *cfg, uint64_t sid,
                 uint64_t now, TapRun *tap_run, TapSegFn seg_fn, void *seg_st,
                 const TapTxPath *tx_path, bool has_tx_path,
                 const char *fls_msg)
{
  uint16_t max_vnet = has_tx_path ? tx_path->vnet_cap : 0;
  CryKey key;
  memset (&key, 0, sizeof (key));
  if (has_tx_path && !tx_path->use_tcp)
    (void)cry_tx_key_get (cry_ctx,
                          MAC_IS_VAL (tx_path->tx_mac) ? tx_path->tx_mac
                                                       : NULL,
                          &key);
  int seg_i = 0;
  size_t seg_bytes = 0;
  size_t head_len = 0;
  uint8_t *pl = NULL;
  size_t pl_len = 0;
  uint8_t *grp_head[4];
  size_t grp_hlen[4];
  uint8_t *grp_pl[4];
  size_t grp_plen[4];
  int grp_cnt = 0;
  while (seg_fn (seg_st, tap_run->uso_bufs[seg_i] + TAP_HR, &head_len, &pl,
                 &pl_len))
    {
      size_t seg_len = head_len + pl_len;
      if (has_tx_path && !tx_path->use_tcp && max_vnet > 0
          && seg_len <= max_vnet && key.is_val)
        {
          grp_head[grp_cnt] = tap_run->uso_bufs[seg_i] + TAP_HR;
          grp_hlen[grp_cnt] = head_len;
          grp_pl[grp_cnt] = pl;
          grp_plen[grp_cnt] = pl_len;
          grp_cnt++;
          if (grp_cnt == 4
              && !tap_gso_grp_fls (udp, cry_ctx, &key, tx_path, now, grp_head,
                                   grp_hlen, grp_pl, grp_plen, grp_cnt,
                                   tap_run->batch_arr, &tap_run->bc))
            {
              cry_key_clr (&key);
              return false;
            }
          if (grp_cnt == 4)
            grp_cnt = 0;
        }
      else
        {
          if (grp_cnt > 0
              && !tap_gso_grp_fls (udp, cry_ctx, &key, tx_path, now, grp_head,
                                   grp_hlen, grp_pl, grp_plen, grp_cnt,
                                   tap_run->batch_arr, &tap_run->bc))
            {
              cry_key_clr (&key);
              return false;
            }
          grp_cnt = 0;
          memcpy (tap_run->uso_bufs[seg_i] + TAP_HR + head_len, pl, pl_len);
          if (!tap_data_tx (udp, cry_ctx, rt, cfg, sid, now,
                            tap_run->uso_bufs[seg_i] + TAP_HR, seg_len,
                            tap_run->frag_bufs, tap_run->batch_arr,
                            &tap_run->bc, tap_run->fast_path,
                            &tap_run->l_nh_ts,
                            has_tx_path ? tx_path : NULL, false, false,
                            false))
            {
              cry_key_clr (&key);
              return false;
            }
        }
      seg_i++;
      seg_bytes += seg_len + PKT_HDR_SZ;
      if (seg_bytes >= 65507 || seg_i >= 32)
        {
          if (grp_cnt > 0
              && !tap_gso_grp_fls (udp, cry_ctx, &key, tx_path, now, grp_head,
                                   grp_hlen, grp_pl, grp_plen, grp_cnt,
                                   tap_run->batch_arr, &tap_run->bc))
            {
              cry_key_clr (&key);
              return false;
            }
          grp_cnt = 0;
          if (!tap_batch_fls (udp, tap_run->batch_arr, &tap_run->bc,
                              fls_msg))
            {
              cry_key_clr (&key);
              return false;
            }
          seg_i = 0;
          seg_bytes = 0;
        }
    }
  if (grp_cnt > 0
      && !tap_gso_grp_fls (udp, cry_ctx, &key, tx_path, now, grp_head,
                           grp_hlen, grp_pl, grp_plen, grp_cnt,
                           tap_run->batch_arr, &tap_run->bc))
    {
      cry_key_clr (&key);
      return false;
    }
  cry_key_clr (&key);
  if (has_tx_path)
    return tap_gso_tx_tail (udp, cry_ctx, rt, cfg, sid, now, tap_run,
                            tx_path, fls_msg);
  if (tap_run->bc > 0
      && !tap_batch_fls (udp, tap_run->batch_arr, &tap_run->bc, fls_msg))
    return false;
  return true;
}
bool
tap_frame_tx (int tap_fd, Udp *udp, Cry *cry_ctx, Rt *rt, const Cfg *cfg,
              uint64_t sid, uint64_t now, uint8_t *vnet_frame,
              size_t vnet_len)
{
  TapRun *tap_run = tap_run_get ();
  if (!tap_run)
    return false;
  if (!vnet_frame || vnet_len <= VNET_HL)
    return true;
  TapTso tso;
  if (tap_tso_fit (vnet_frame, vnet_len, &tso))
    {
      TapTxPath tx_path;
      bool has_tx_path = tap_tx_path_fit (rt, cfg, now, vnet_frame + VNET_HL,
                                          tap_run->fast_path,
                                          &tap_run->l_nh_ts, &tx_path);
      if (has_tx_path)
        {
          if (tx_path.use_tcp && (size_t)vnet_len <= (size_t)tx_path.vnet_cap)
            return tap_data_tx (udp, cry_ctx, rt, cfg, sid, now, vnet_frame,
                                vnet_len, tap_run->frag_bufs,
                                tap_run->batch_arr, &tap_run->bc,
                                tap_run->fast_path, &tap_run->l_nh_ts,
                                &tx_path, true, true, false);
          int par_rc = tap_tso_tx_par (udp, cry_ctx, rt, cfg, sid, now, &tso,
                                       &tx_path, tap_run->frag_bufs,
                                       tap_run->batch_arr, &tap_run->bc,
                                       tap_run->fast_path, &tap_run->l_nh_ts,
                                       tap_run->uso_bufs);
          if (par_rc < 0)
            return false;
          if (par_rc > 0)
            return tap_gso_tx_tail (udp, cry_ctx, rt, cfg, sid, now,
                                    tap_run, &tx_path,
                                    "udp: batch send failed during tso flush");
        }
      return tap_gso_tx_segs (udp, cry_ctx, rt, cfg, sid, now, tap_run,
                              tso_seg_adp, &tso, &tx_path, has_tx_path,
                              "udp: batch send failed during tso flush");
    }
  TapUso uso;
  if (tap_uso_fit (vnet_frame, vnet_len, &uso))
    {
      TapTxPath tx_path;
      bool has_tx_path = tap_tx_path_fit (rt, cfg, now, vnet_frame + VNET_HL,
                                          tap_run->fast_path,
                                          &tap_run->l_nh_ts, &tx_path);
      if (has_tx_path && tx_path.use_tcp
          && (size_t)vnet_len <= (size_t)tx_path.vnet_cap)
        return tap_data_tx (udp, cry_ctx, rt, cfg, sid, now, vnet_frame,
                            vnet_len, tap_run->frag_bufs, tap_run->batch_arr,
                            &tap_run->bc, tap_run->fast_path,
                            &tap_run->l_nh_ts, &tx_path, true, true, false);
      return tap_gso_tx_segs (udp, cry_ctx, rt, cfg, sid, now, tap_run,
                              uso_seg_adp, &uso, &tx_path, has_tx_path,
                              "udp: batch send failed during uso flush");
    }
  return tap_pkt_tx (tap_fd, udp, cry_ctx, rt, cfg, sid, now, vnet_frame,
                     vnet_len, tap_run->frag_bufs, tap_run->batch_arr,
                     &tap_run->bc, tap_run->fast_path, &tap_run->l_nh_ts);
}

bool
tap_frame_flush (Udp *udp)
{
  TapRun *tap_run = tap_run_get ();
  if (!tap_run)
    return false;
  if (tap_run->bc <= 0)
    return true;
  return tap_batch_fls (udp, tap_run->batch_arr, &tap_run->bc,
                        "udp: batch send failed during final flush");
}

void
on_tap (int tap_fd, Udp *udp, Cry *cry_ctx, Rt *rt, const Cfg *cfg,
        uint64_t sid, uint64_t now)
{
  uint8_t (*frame_bufs)[TAP_F_MAX + TAP_HR + TAP_TR] = tap_frame_bufs_get ();
  if (!frame_bufs)
    return;
  for (;;)
    {
      bool hit_eagain = false;
      int rd_cnt = 0;
      for (int i = 0; i < TAP_RING_MAX; i++)
        {
          if (udp_w_want (udp))
            break;
          uint8_t *pl_ptr = frame_bufs[i] + TAP_HR;
          ssize_t n = read (tap_fd, pl_ptr, TAP_F_MAX);
          if (n <= 0)
            {
              if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
                hit_eagain = true;
              break;
            }
          rd_cnt++;
          if (!tap_frame_tx (tap_fd, udp, cry_ctx, rt, cfg, sid, now, pl_ptr,
                             (size_t)n))
            {
              rd_cnt = -1;
              break;
            }
          if (tp_tx_pending ())
            break;
        }
      if (!tap_frame_flush (udp))
        break;
      if (rd_cnt < 0 || udp_w_want (udp) || tp_tx_pending () || hit_eagain
          || rd_cnt < TAP_RING_MAX)
        break;
    }
}

static bool
rx_src_ep_get (const TpSrc *tp_src, const uint8_t udp_src_ip[16],
               uint16_t udp_src_port, uint8_t out_ip[16], uint16_t *out_port)
{
  if (!out_ip || !out_port)
    return false;
  memset (out_ip, 0, 16);
  *out_port = 0;
  if (tp_src && tp_src->route_port != 0)
    {
      memcpy (out_ip, tp_src->route_ip, 16);
      *out_port = tp_src->route_port;
      return true;
    }
  if (udp_src_ip && udp_src_port != 0)
    {
      memcpy (out_ip, udp_src_ip, 16);
      *out_port = udp_src_port;
      return true;
    }
  return false;
}

static size_t
pong_bld_any (Cry *cry_ctx, const Cfg *cfg, uint64_t req_ts, uint64_t sid,
              uint64_t ts, uint64_t prb_tok, uint8_t *buf)
{
  size_t len = 0;
  if (cry_ctx->auth_ibs)
    ibs_pong_bld (cry_ctx, cfg->mac, cfg->port, req_ts, sid, ts, prb_tok,
                  buf, &len);
  else
    pong_bld (cry_ctx, cfg->mac, cfg->port, req_ts, sid, ts, prb_tok, buf,
              &len);
  return len;
}

static void
on_rx_dec_pkt (LoopRxCtx *ctx, const TpSrc *tp_src, const uint8_t udp_src_ip[16],
               uint16_t udp_src_port, const uint8_t dec_peer_mac[6],
               size_t pkt_len, const PktHdr *hdr, uint8_t *pt, size_t pt_len,
               uint64_t ts)
{
  if (!ctx || !ctx->udp || !ctx->cry_ctx || !ctx->rt || !ctx->cfg || !hdr)
    return;

  int tap_fd = ctx->tap_fd;
  Udp *udp = ctx->udp;
  Cry *cry_ctx = ctx->cry_ctx;
  Rt *rt = ctx->rt;
  const Cfg *cfg = ctx->cfg;
  uint64_t sid = ctx->sid;
  PPool *pool = ctx->pool;

  uint8_t src_ip[16] = { 0 };
  uint16_t src_port = 0;
  bool has_src = rx_src_ep_get (tp_src, udp_src_ip, udp_src_port, src_ip,
                                &src_port);
  uint8_t src_tp_mask = (tp_src && tp_src->is_tcp) ? TP_MASK_TCP : TP_MASK_UDP;
  uint8_t src_peer_mac[6] = { 0 };
  bool has_src_peer = false;
  if (ctx->has_id)
    {
      memcpy (src_peer_mac, ctx->id_mac, 6);
      has_src_peer = true;
    }
  else if (tp_src && tp_src->is_tcp && MAC_IS_VAL (tp_src->peer_mac))
    {
      memcpy (src_peer_mac, tp_src->peer_mac, 6);
      has_src_peer = true;
    }
  else if (dec_peer_mac && MAC_IS_VAL (dec_peer_mac))
    {
      memcpy (src_peer_mac, dec_peer_mac, 6);
      has_src_peer = true;
    }
  else if (has_src)
    {
      has_src_peer = rt_ep_peer_mac (rt, src_ip, src_port, src_peer_mac);
    }

  if (ctx->adm && cry_ctx->auth_ibs && !ctx->has_id && hdr->rel_f == 0
      && hdr->pkt_type != PT_IBS_CKIE
      && !(has_src && is_ip_loopback (src_ip)))
    {
      bool is_pp = hdr->pkt_type == PT_PING || hdr->pkt_type == PT_PONG;
      AdjOut out;
      bool admit = false;
      if (tp_src && tp_src->is_tcp && is_pp)
        {
          adm_judge_ibs (ctx->adm, cry_ctx, rt, ctx->adv, cfg,
                         hdr->pkt_type, pt, pt_len, NULL,
                         has_src ? src_ip : NULL, src_port, true, ts, &out);
          admit = out.res == ADJ_ADMIT;
        }
      else if (!is_pp)
        {
          const uint8_t *id = NULL;
          bool has_idv = false;
          if (tp_src && tp_src->is_tcp && MAC_IS_VAL (tp_src->peer_mac))
            {
              id = tp_src->peer_mac;
              has_idv = true;
            }
          else if (dec_peer_mac && MAC_IS_VAL (dec_peer_mac))
            {
              id = dec_peer_mac;
              has_idv = true;
            }
          admit = adm_judge_aead (ctx->adm, rt, cfg, id, has_idv,
                                  has_src ? src_ip : NULL, src_port, ts,
                                  &out);
        }
      else
        admit = true;
      if (!admit)
        return;
      if (out.has_mac)
        {
          memcpy (src_peer_mac, out.mac, 6);
          has_src_peer = true;
          memcpy (ctx->id_mac, out.mac, 6);
          ctx->has_id = true;
        }
    }

  if (hdr->pkt_type == PT_DATA)
    {
      if (pt_len < VNET_HL + ETH_HLEN)
        {
          rt->bad_drop_cnt++;
          return;
        }
      if (hdr->rel_f == 0)
        {
          const uint8_t *frame = pt + VNET_HL;
          uint8_t src_mac[6] = { 0 };
          bool has_frame_src
              = mesh_src_mac_from_frame (frame, cfg->mac, src_mac);
          if (has_src && rt_dat_upd (rt, src_ip, src_port, ts))
            {
              if (has_frame_src && memcmp (src_mac, cfg->mac, 6) != 0
                  && cfg->p2p && cry_ctx->auth_ibs)
                adm_evidence (ctx->adm, cfg, src_mac, src_ip, src_port);
              else if (has_frame_src && memcmp (src_mac, cfg->mac, 6) != 0
                       && cfg->p2p)
                rt_ep_upd (rt, src_mac, src_ip, src_port, src_tp_mask, ts);
            }
          tap_deliver_vnet (tap_fd, pt, pt_len, ctx->direct, ctx->zc_ok);
          return;
        }
      if (hdr->hop_c <= 1)
        {
          rt->bad_drop_cnt++;
          fprintf (stderr,
                   "routing: drop: ttl expired, routing loop detected\n");
          return;
        }
      uint8_t dest_mac[6] = { 0 };
      const uint8_t *frame = pt + VNET_HL;
      if (!mesh_dst_mac_from_frame (frame, cfg->mac, dest_mac))
        {
          rt->bad_drop_cnt++;
          return;
        }
      if (memcmp (dest_mac, cfg->mac, 6) == 0)
        {
          tap_deliver_vnet (tap_fd, pt, pt_len, ctx->direct, ctx->zc_ok);
        }
      else if (has_src)
        {
          rel_fwd_dat (udp, cry_ctx, rt, cfg, dest_mac, pt, pt_len,
                       (uint8_t)(hdr->hop_c - 1), ts, src_ip, src_port);
        }
      return;
    }

  if (ctrl_pkt_is (hdr->pkt_type))
    rt->ctrl_rx_b += (uint64_t)pkt_len;

  switch (hdr->pkt_type)
    {
    case PT_FRAG:
      {
        const uint8_t *payload = pt;
        size_t payload_len = pt_len;
        uint8_t dest_mac[6] = { 0 };
        if (hdr->rel_f != 0)
          {
            if (payload_len < 6 + sizeof (FragHdr))
              {
                rt->bad_drop_cnt++;
                break;
              }
            if (hdr->hop_c <= 1)
              {
                rt->bad_drop_cnt++;
                fprintf (stderr,
                         "routing: drop: ttl expired, routing loop detected\n");
                break;
              }
            memcpy (dest_mac, payload, 6);
            payload += 6;
            payload_len -= 6;
          }
        if (payload_len < sizeof (FragHdr))
          {
            rt->bad_drop_cnt++;
            break;
          }
        uint32_t msg_id = ((uint32_t)payload[0] << 24)
                          | ((uint32_t)payload[1] << 16)
                          | ((uint32_t)payload[2] << 8)
                          | (uint32_t)payload[3];
        uint16_t off_mf
            = (uint16_t)(((uint16_t)payload[4] << 8) | payload[5]);
        uint32_t frag_off
            = (uint32_t)(off_mf & FRAG_OFF_MASK) * FRAG_OFF_UNIT;
        bool mf = (off_mf & FRAG_MF_MASK) != 0;
        const uint8_t *chunk = payload + sizeof (FragHdr);
        size_t chunk_len = payload_len - sizeof (FragHdr);
        if (hdr->rel_f != 0 && memcmp (dest_mac, cfg->mac, 6) != 0)
          {
            if (has_src)
              relay_fwd_frag (udp, cry_ctx, rt, cfg, dest_mac, msg_id, frag_off,
                              mf, chunk, chunk_len,
                              (uint8_t)(hdr->hop_c - 1), ts, src_ip, src_port);
            break;
          }
        if (!has_src)
          break;
        if (frag_off > FRAG_DATA_MAX)
          {
            rt->bad_drop_cnt++;
            break;
          }
        uint16_t full_len = 0;
        uint8_t *full_l3
            = frag_asm (src_ip, msg_id, frag_off, mf, chunk, chunk_len,
                        &full_len);
        if (!full_l3)
          break;
        if (full_len < VNET_HL + ETH_HLEN)
          {
            rt->bad_drop_cnt++;
            break;
          }
        const uint8_t *frame = full_l3 + VNET_HL;
        uint8_t src_mac[6] = { 0 };
        bool has_frame_src
            = mesh_src_mac_from_frame (frame, cfg->mac, src_mac);
        if (hdr->rel_f == 0)
          {
            if (rt_dat_upd (rt, src_ip, src_port, ts))
              {
                if (has_frame_src && memcmp (src_mac, cfg->mac, 6) != 0
                    && cfg->p2p && cry_ctx->auth_ibs)
                  adm_evidence (ctx->adm, cfg, src_mac, src_ip, src_port);
                else if (has_frame_src
                         && memcmp (src_mac, cfg->mac, 6) != 0 && cfg->p2p)
                  rt_ep_upd (rt, src_mac, src_ip, src_port, src_tp_mask, ts);
              }
          }
        tap_deliver_vnet (tap_fd, full_l3, full_len, ctx->direct, false);
        break;
      }
    case PT_MTU_PRB:
      {
        if (!has_src)
          break;
        uint32_t probe_id = 0;
        uint16_t probe_mtu = 0;
        if (nbr_prs_mtu_prb (pt, pt_len, &probe_id, &probe_mtu) != 0)
          {
            rt->bad_drop_cnt++;
            break;
          }
        static uint8_t ack_buf[UDP_PL_MAX];
        size_t ack_len = 0;
        mtu_ack_bld (cry_ctx, probe_id, probe_mtu,
                     has_src_peer ? src_peer_mac : NULL, ack_buf, &ack_len);
        for (uint32_t ack = 0; ack < RT_PRB_BST; ack++)
          {
            if (!ctrl_send (udp, rt, cfg, tp_src, src_ip, src_port, ack_buf,
                            ack_len))
              break;
            ctrl_tx_mark (rt, NULL, ack_len, src_ip, src_port, ts);
          }
        break;
      }
    case PT_MTU_ACK:
      {
        if (!has_src)
          break;
        uint32_t probe_id = 0;
        uint16_t probe_mtu = 0;
        if (nbr_prs_mtu_prb (pt, pt_len, &probe_id, &probe_mtu) != 0)
          {
            rt->bad_drop_cnt++;
            break;
          }
        rt_pmtu_ack_ep (rt, src_ip, src_port, probe_id, probe_mtu, ts);
        break;
      }
    case PT_STAT_REQ:
      {
        if (!has_src || !is_ip_loopback (src_ip))
          break;
        uint32_t req_id = 0;
        if (pkt_prs_stat_req (pt, pt_len, &req_id) != 0)
          break;
        size_t txt_len = status_buf_bld (NULL, 0, rt, cfg, pool);
        char *txt = calloc (1, txt_len + 1U);
        if (!txt)
          break;
        (void)status_buf_bld (txt, txt_len + 1U, rt, cfg, pool);
        status_rsp_tx_local (cry_ctx, src_ip, src_port, req_id, txt, txt_len);
        free (txt);
        break;
      }
    case PT_PING:
      {
        uint64_t req_ts = 0;
        uint64_t peer_sid = 0;
        uint64_t prb_tok = 0;
        uint8_t peer_mac[6];
        if (on_ping (pt, pt_len, &req_ts, &peer_sid, peer_mac, NULL,
                     &prb_tok)
            != 0)
          {
            rt->bad_drop_cnt++;
            break;
          }
        uint64_t pong_wts = wall_ts ();
        const uint8_t *peer_pk = on_ping_kx (pt, pt_len);
        if (peer_pk && !cry_ctx->auth_ibs)
          (void)cry_peer_rekey (cry_ctx, cfg->mac, peer_mac, peer_pk);
        if (tp_src && tp_src->is_tcp && prb_tok != 0)
          {
            static uint8_t pong_buf[UDP_PL_MAX];
            size_t pong_len = 0;
            if (cry_ctx->auth_ibs)
              {
                uint8_t pl[PONG_PL_SZ];
                pl_u64_wr (pl, req_ts);
                pl_u64_wr (pl + 8, sid);
                memcpy (pl + 16, cfg->mac, 6);
                pl_u16_wr (pl + 22, cfg->port);
                pl_u64_wr (pl + 24, pong_wts);
                pl_u64_wr (pl + 32, prb_tok);
                uint8_t phdr[PKT_CH_SZ];
                hdr_bld (PT_PONG, 0, 32, phdr);
                pkt_enc_to (cry_ctx, peer_mac, phdr, pl, sizeof (pl),
                            pong_buf, &pong_len);
              }
            else
              pong_len = pong_bld_any (cry_ctx, cfg, req_ts, sid, pong_wts,
                                       prb_tok, pong_buf);
            if (pong_len > 0)
              (void)ctrl_send (udp, rt, cfg, tp_src,
                               has_src ? src_ip : NULL, src_port, pong_buf,
                               pong_len);
            break;
          }
        if (!cry_ctx->auth_ibs)
          {
            {
              Re *sre = rt_dir_ent (rt, peer_mac);
              if (sre && peer_sid != 0 && sre->sid != peer_sid)
                rt_adm_sess (rt, peer_mac, peer_sid, ts);
            }
            if (hdr->rel_f == 0 && has_src)
              rt_ep_upd (rt, peer_mac, src_ip, src_port, src_tp_mask, ts);
          }
        if (cfg->p2p && hdr->rel_f == 0 && has_src
            && !p_is_me (rt, cfg->mac, src_ip, src_port))
          pp_add (pool, src_ip, src_port, ts, true);
        static uint8_t pong_buf[UDP_PL_MAX];
        size_t pong_len = pong_bld_any (cry_ctx, cfg, req_ts, sid, pong_wts,
                                        prb_tok, pong_buf);
        if (ctrl_send (udp, rt, cfg, tp_src, has_src ? src_ip : NULL, src_port,
                       pong_buf, pong_len))
          ctrl_tx_mark (rt, &rt->pong_tx_cnt, pong_len,
                        has_src ? src_ip : NULL, src_port, ts);
        break;
      }
    case PT_PONG:
      {
        uint64_t req_ts = 0;
        uint64_t peer_sid = 0;
        uint64_t peer_rx_ts = 0;
        uint64_t prb_tok = 0;
        uint8_t peer_mac[6];
        if (on_pong (pt, pt_len, &req_ts, &peer_sid, peer_mac, NULL,
                     &peer_rx_ts, &prb_tok)
            != 0)
          {
            rt->bad_drop_cnt++;
            break;
          }
        const uint8_t *peer_pk = on_pong_kx (pt, pt_len);
        if (peer_pk && !cry_ctx->auth_ibs)
          (void)cry_peer_rekey (cry_ctx, cfg->mac, peer_mac, peer_pk);
        if (!cry_ctx->auth_ibs)
          {
            {
              Re *sre = rt_dir_ent (rt, peer_mac);
              if (sre && peer_sid != 0 && sre->sid != peer_sid)
                rt_adm_sess (rt, peer_mac, peer_sid, ts);
            }
            if (hdr->rel_f == 0 && has_src)
              rt_ep_upd (rt, peer_mac, src_ip, src_port, src_tp_mask, ts);
          }
        uint64_t wnow = wall_ts ();
        uint32_t rtt = (uint32_t)(wnow >= req_ts ? (wnow - req_ts) : 0);
        if (rtt == 0)
          rtt = 1;
        bool has_fwd = peer_rx_ts != 0;
        int64_t fwd_obs
            = has_fwd ? (int64_t)peer_rx_ts - (int64_t)req_ts : 0;
        if (!rt_ping_sample_upd (rt, peer_mac, prb_tok, rtt, fwd_obs,
                                 has_fwd,
                                 (hdr->rel_f == 0 && has_src) ? src_ip
                                                              : NULL,
                                 src_port, ts)
            && has_src)
          rt_rtt_upd (rt, peer_mac, src_ip, src_port, rtt, fwd_obs,
                      has_fwd, ts, true);
        if (cfg->p2p && hdr->rel_f == 0 && has_src
            && !p_is_me (rt, cfg->mac, src_ip, src_port))
          pp_add (pool, src_ip, src_port, ts, true);
        break;
      }
    case PT_ADV_UPD:
      {
        if (!has_src || !has_src_peer)
          break;
        uint32_t ack_seq = 0;
        int arc = adv_on_upd (ctx->adv, src_peer_mac, pt, pt_len, &ack_seq);
        if (arc < 0)
          {
            rt->bad_drop_cnt++;
            break;
          }
        if (arc == 0)
          {
            bool is_mod = false;
            adv_import (pt + 4, pt_len - 4, src_ip, src_port, src_peer_mac,
                    cfg->mac, rt, pool, cfg->p2p, ts, &is_mod);
          }
        {
          static uint8_t ack_buf[UDP_PL_MAX];
          size_t ack_len = 0;
          adv_ack_bld (cry_ctx, ack_seq, src_peer_mac, ack_buf, &ack_len);
          if (ack_len > 0
              && ctrl_send (udp, rt, cfg, tp_src, src_ip, src_port, ack_buf,
                            ack_len))
            ctrl_tx_mark (rt, NULL, ack_len, src_ip, src_port, ts);
        }
        break;
      }
    case PT_ADV_ACK:
      {
        if (!has_src_peer)
          break;
        adv_on_ack (ctx->adv, src_peer_mac, pt, pt_len, ts);
        break;
      }
    case PT_HP:
      {
        if (cfg->p2p)
          on_hp (pt, pt_len, cry_ctx, udp, rt, cfg, cfg->mac, sid, ts);
        break;
      }
    default:
      rt->bad_drop_cnt++;
      break;
    }
}

static bool
on_tcp_frame (const uint8_t *frame, size_t len, const TpSrc *src, void *arg)
{
  LoopRxCtx *ctx = arg;
  if (!ctx || !ctx->cry_ctx || !frame || len == 0)
    return false;

  uint64_t ts = sys_ts ();
  frag_reap_tk (ts);

  uint8_t src_ip[16] = { 0 };
  uint16_t src_port = 0;
  bool has_src = rx_src_ep_get (src, NULL, 0, src_ip, &src_port);

  bool is_loopback = is_ip_loopback (src_ip);
  bool rp_fail = len >= PKT_HDR_SZ && !is_loopback && !rx_rp_chk (frame, ts);
  if (len < PKT_HDR_SZ || rp_fail)
    {
      if (rp_fail && ctx->rt)
        {
          ctx->rt->rp_drop_cnt++;
          ctx->rt->rp_kn_drop_cnt++;
        }
      else if (ctx->rt)
        ctx->rt->oth_drop_cnt++;
      return false;
    }

  static _Thread_local uint8_t pt_buf[TP_VNET_MAX + PKT_CH_SZ];
  PktHdr hdr;
  uint8_t *pt = NULL;
  size_t pt_len = 0;
  bool used_psk = false;
  uint8_t dec_peer_mac[6] = { 0 };
  int aead_fail = 0;
  if (pkt_dec_from (ctx->cry_ctx, src && src->is_tcp ? src->peer_mac : NULL,
                    (uint8_t *)frame, len, pt_buf, sizeof (pt_buf), &hdr, &pt,
                    &pt_len, &used_psk, dec_peer_mac, &aead_fail)
      != 0)
    {
      if (ctx->rt)
        aead_drop_note (ctx->rt, aead_fail);
      return false;
    }
  if (!psk_dec_ok (used_psk, is_loopback, hdr.pkt_type))
    {
      if (ctx->rt)
        ctx->rt->oth_drop_cnt++;
      return false;
    }
  bool bypass_replay = is_loopback && hdr.pkt_type == PT_STAT_REQ;
  bool rp_kn = false;
  if (!bypass_replay && !rx_rp_cmt (frame, &rp_kn, ts))
    {
      if (ctx->rt)
        {
          ctx->rt->rp_drop_cnt++;
          if (rp_kn)
            ctx->rt->rp_kn_drop_cnt++;
          else
            ctx->rt->rp_un_drop_cnt++;
        }
      return false;
    }
  if (has_src)
    {
      static _Thread_local uint8_t last_ack_ip[16];
      static _Thread_local uint16_t last_ack_port = 0;
      static _Thread_local uint64_t last_ack_ts = 0;
      if (last_ack_ts != ts || last_ack_port != src_port
          || memcmp (last_ack_ip, src_ip, 16) != 0)
        {
          rt_rx_ack (ctx->rt, src_ip, src_port, ts);
          memcpy (last_ack_ip, src_ip, 16);
          last_ack_port = src_port;
          last_ack_ts = ts;
        }
    }
  on_rx_dec_pkt (ctx, src, NULL, 0, dec_peer_mac, len, &hdr, pt, pt_len, ts);
  return true;
}

static void
adm_seed_once (const Cry *cry_ctx, Rt *rt, const Cfg *cfg, PPool *pool)
{
  if (cry_ctx->auth_ibs)
    adm_seed (adm_glob (), rt, cfg, pool);
}

void
on_udp (int tap_fd, Udp *udp, Cry *cry_ctx, Rt *rt, const Cfg *cfg,
        uint64_t sid, PPool *pool, Adv *adv)
{
  static UdpRxPkt pkt_arr[BATCH_MAX];
  static UdpDecRes dec_arr[BATCH_MAX];
  LoopRxCtx ctx = { .tap_fd = tap_fd,
                    .udp = udp,
                    .cry_ctx = cry_ctx,
                    .rt = rt,
                    .cfg = cfg,
                    .sid = sid,
                    .pool = pool,
                    .adv = adv,
                    .adm = adm_glob () };
  int rc = udp_rx_pkt_arr (udp, pkt_arr, BATCH_MAX);
  if (rc <= 0)
    return;
  ctx.direct = (rc == 1);
  ctx.zc_ok = true;
  adm_seed_once (cry_ctx, rt, cfg, pool);
  uint64_t ts = sys_ts ();
  udp_dec_run (cry_ctx, rt, pkt_arr, dec_arr, rc, ts);
  frag_reap_tk (ts);

  uint8_t last_src_ip[16] = { 0 };
  uint16_t last_src_port = 0;
  bool has_last_src = false;

  for (int i = 0; i < rc; i++)
    {
      uint8_t *src_ip = pkt_arr[i].src_ip;
      uint16_t src_port = pkt_arr[i].src_port;
      size_t pkt_len = pkt_arr[i].data_len;
      PktHdr *hdr = &dec_arr[i].hdr;
      uint8_t *pt = dec_arr[i].pt;
      size_t pt_len = dec_arr[i].pt_len;
      if (dec_arr[i].dec_res != 0)
        {
          if (dec_arr[i].drop_why == DROP_WHY_IBS)
            {
              {
                Adm *adm = adm_glob ();
                adm_lock (adm);
                adm->drop_oth++;
                adm_unlock (adm);
              }
              rt->ibs_drop_cnt++;
            }
          else if (dec_arr[i].drop_why == DROP_WHY_RP)
            {
              rt->rp_drop_cnt++;
              if (dec_arr[i].rp_known)
                rt->rp_kn_drop_cnt++;
              else
                rt->rp_un_drop_cnt++;
            }
          else if (dec_arr[i].drop_why == DROP_WHY_AEAD)
            aead_drop_note (rt, dec_arr[i].aead_fail);
          else
            rt->oth_drop_cnt++;
          continue;
        }
      if (hdr->pkt_type == PT_IBS_CKIE)
        {
          adm_on_ckie (adm_glob (), src_ip, src_port, pt, pt_len);
          if (pt_len >= IBS_CKIE_PL_SZ)
            {
              for (uint32_t ri = 0; ri < rt->cnt; ri++)
                {
                  Re *re = &rt->re_arr[ri];
                  if (re->r2d != 0)
                    continue;
                  if (memcmp (re->ep_ip, src_ip, 16) != 0
                      || re->ep_port != src_port)
                    continue;
                  memcpy (re->ibs_ckie, pt, IBS_CKIE_SZ);
                  re->ibs_ckie_ok = true;
                }
            }
          continue;
        }
      ctx.has_id = false;
      if (cry_ctx->auth_ibs
          && (hdr->pkt_type == PT_PING || hdr->pkt_type == PT_PONG))
        {
          AdjOut out;
          adm_judge_ibs (adm_glob (), cry_ctx, rt, adv, cfg,
                         hdr->pkt_type, pt, pt_len, dec_arr[i].sig,
                         src_ip, src_port, false, ts, &out);
          if (out.res == ADJ_CHAL)
            {
              uint8_t cbuf[PKT_CH_SZ + IBS_CKIE_PL_SZ];
              hdr_bld (PT_IBS_CKIE, 0, 32, cbuf);
              memcpy (cbuf + PKT_CH_SZ, out.ckie_pl, IBS_CKIE_PL_SZ);
              if (!tp_send_ctrl (udp, rt, cfg, src_ip, src_port, cbuf,
                                 sizeof (cbuf)))
                rt->ckie_fail_cnt++;
              continue;
            }
          if (out.res == ADJ_DROP)
            {
              rt->ibs_drop_cnt++;
              continue;
            }
          if (out.has_mac)
            {
              memcpy (ctx.id_mac, out.mac, 6);
              ctx.has_id = true;
            }
        }
      if (!has_last_src || src_port != last_src_port
          || memcmp (src_ip, last_src_ip, 16) != 0)
        {
          rt_rx_ack (rt, src_ip, src_port, ts);
          memcpy (last_src_ip, src_ip, 16);
          last_src_port = src_port;
          has_last_src = true;
        }

      on_rx_dec_pkt (&ctx, NULL, src_ip, src_port,
                     dec_arr[i].has_peer_mac ? dec_arr[i].peer_mac : NULL,
                     pkt_len, hdr, pt, pt_len, ts);
    }
  gro_fls_all (tap_fd);
}

static void
ctrl_rate_upd (Rt *rt, uint64_t ts)
{
  if (!rt)
    return;
  if (rt->ctrl_last_ts == 0 || ts < rt->ctrl_last_ts)
    {
      rt->ctrl_last_ts = ts;
      rt->ctrl_last_tx_b = rt->ctrl_tx_b;
      rt->ctrl_last_rx_b = rt->ctrl_rx_b;
      return;
    }
  if (ts == rt->ctrl_last_ts)
    return;
  uint64_t diff_ms = ts - rt->ctrl_last_ts;
  rt->ctrl_now_tx_bps
      = ((rt->ctrl_tx_b - rt->ctrl_last_tx_b) * 1000ULL) / diff_ms;
  rt->ctrl_now_rx_bps
      = ((rt->ctrl_rx_b - rt->ctrl_last_rx_b) * 1000ULL) / diff_ms;
  rt->ctrl_last_ts = ts;
  rt->ctrl_last_tx_b = rt->ctrl_tx_b;
  rt->ctrl_last_rx_b = rt->ctrl_rx_b;
}

void
on_tmr (int timer_fd, Udp *udp, Cry *cry_ctx, Rt *rt, const Cfg *cfg,
        uint16_t act_port, uint64_t sid, PPool *pool, Adv *adv)
{
  uint8_t exp_buf[8];
  if (read (timer_fd, exp_buf, sizeof (exp_buf)) < 0)
    {
      if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
        {
          perror ("loop: read(timer_fd) failed");
        }
    }
  uint64_t ts = sys_ts ();
  cry_kx_rotate (cry_ctx, ts);
  udp_err_ev_drain (rt, ts);
  if (cfg->mtu_probe)
    rt_mtu_tk (rt, ts);
  else
    rt_mtu_probe_idle (rt);
  if (rt->loc_last_ts == 0 || ts < rt->loc_last_ts
      || (ts - rt->loc_last_ts) >= ((uint64_t)UPD_TK * 1000ULL))
    {
      rt_loc_add (rt, cfg->mac, act_port, cfg->tp_mask, ts);
      rt->loc_last_ts = ts;
    }
  rt_prn_st (rt, cfg, ts);
  rt_src_gc (rt, ts);
  pp_gc (pool, ts);
  {
    static const uint8_t z_mac[6] = { 0 };
    for (int i = 0; i < pool->cnt; i++)
      {
        rt_ep_upd (rt, z_mac, pool->re_arr[i].ip, pool->re_arr[i].port, 0, ts);
      }
  }
  for (uint32_t i = 0; i < rt->cnt; i++)
    {
      Re *re = &rt->re_arr[i];
      if (re->r2d != 0)
        continue;
      if (memcmp (re->mac, cfg->mac, 6) == 0)
        continue;
      if (!cfg->p2p && !re->is_static)
        continue;

      bool is_unmapped = mac_is_z (re->mac);
      bool needs_probe = is_unmapped || re->state == RT_PND
                         || re->rt_m >= RT_F_INF || rt_fwd_unp (re, ts);
      if (needs_probe)
        {
          if (re->prb_ts > 0 && ts >= re->prb_ts
              && (ts - re->prb_ts) < (RT_KA_TMO / 4))
            continue;
          if (re->unp_ts > 0 && ts > re->unp_ts
              && (ts - re->unp_ts) > RT_CAND_AGE)
            continue;
          pulse_tx (udp, cry_ctx, rt, cfg, re, ts, sid, true);
          continue;
        }

      if (re->state != RT_ACT)
        continue;
      if (!rt_ka_due (re, ts))
        continue;
      if (re->unp_ts > 0 && ts > re->unp_ts
          && (ts - re->unp_ts) > RT_CAND_AGE)
        continue;
      pulse_tx (udp, cry_ctx, rt, cfg, re, ts, sid, false);
    }
  if (cfg->mtu_probe)
    {
      for (int burst = 0; burst < 3; burst++)
        {
          Re prb_re;
          uint16_t prb_mtu = 0;
          uint32_t probe_id = 0;
          if (!rt_mprb_rdy (rt, ts, &prb_re, &prb_mtu, &probe_id))
            break;
          if (prb_re.state != RT_ACT)
            continue;
          static uint8_t prb_buf[UDP_PL_MAX];
          size_t probe_len = 0;
          uint16_t prb_o_oh = is_ip_v4m (prb_re.ep_ip) ? 20U : 40U;
          uint16_t prb_u_oh = (uint16_t)(prb_o_oh + 8U);
          size_t t_pl_len
              = (prb_mtu > prb_u_oh) ? (size_t)(prb_mtu - prb_u_oh)
                                     : (size_t)PKT_HDR_SZ;
          uint8_t prb_mac[6] = { 0 };
          bool has_prb_mac
              = rt_ep_peer_mac (rt, prb_re.ep_ip, prb_re.ep_port, prb_mac);
          mtu_prb_bld (cry_ctx, probe_id, prb_mtu, t_pl_len,
                       has_prb_mac ? prb_mac : NULL, prb_buf, &probe_len);
          if (tp_send_ctrl (udp, rt, cfg, prb_re.ep_ip, prb_re.ep_port,
                            prb_buf, probe_len))
            rt_tx_ack (rt, prb_re.ep_ip, prb_re.ep_port, ts);
        }
    }
  adm_seed_once (cry_ctx, rt, cfg, pool);
  if (cry_ctx->auth_ibs)
    adm_tick (adm_glob (), rt, cry_ctx, adv, cfg, ts);
  ctrl_rate_upd (rt, ts);
}

static void
status_append (char *buf, size_t cap, size_t *len, const char *fmt, ...)
{
  if (!len)
    return;
  va_list ap;
  va_start (ap, fmt);
  int rc;
  if (!buf || cap == 0)
    rc = vsnprintf (NULL, 0, fmt, ap);
  else if (*len >= cap)
    rc = 0;
  else
    rc = vsnprintf (buf + *len, cap - *len, fmt, ap);
  va_end (ap);
  if (rc <= 0)
    return;
  size_t add = (size_t)rc;
  if (!buf || cap == 0)
    {
      *len += add;
      return;
    }
  if (add >= cap - *len)
    *len = cap - 1;
  else
    *len += add;
}

static bool
ctrl_pkt_is (uint8_t pkt_type)
{
  return pkt_type == PT_PING || pkt_type == PT_PONG
         || pkt_type == PT_ADV_UPD
         || pkt_type == PT_ADV_ACK;
}

static void
fmt_rate (char *buf, size_t cap, uint64_t bps)
{
  static const char *u[] = { "B/s", "KiB/s", "MiB/s", "GiB/s" };
  double v = (double)bps;
  int idx = 0;
  while (v >= 1024.0 && idx < 3)
    {
      v /= 1024.0;
      idx++;
    }
  snprintf (buf, cap, "%.1f %s", v, u[idx]);
}

static void
fmt_size (char *buf, size_t cap, uint64_t bytes)
{
  static const char *u[] = { "B", "KiB", "MiB", "GiB" };
  double v = (double)bytes;
  int idx = 0;
  while (v >= 1024.0 && idx < 3)
    {
      v /= 1024.0;
      idx++;
    }
  snprintf (buf, cap, "%.1f %s", v, u[idx]);
}

static size_t
status_emit_core (int fd, char *buf, size_t cap, Rt *rt, const Cfg *cfg,
                  PPool *pool)
{
  size_t len = 0;
  if ((fd < 0 && buf && cap == 0) || !rt || !cfg || !pool)
    return 0;
#define STATUS_PUT(...)                                                        \
  do                                                                           \
    {                                                                          \
      if (fd >= 0)                                                             \
        dprintf (fd, __VA_ARGS__);                                             \
      else                                                                     \
        status_append (buf, cap, &len, __VA_ARGS__);                           \
    }                                                                          \
  while (0)
  int um_cnt = 0;
  uint8_t z_mac[6] = { 0 };
  uint64_t now = sys_ts ();
  uint64_t up_ms = (rt->boot_ts > 0 && now > rt->boot_ts) ? (now - rt->boot_ts)
                                                           : 0;
  uint64_t ctrl_avg_tx_bps
      = (up_ms > 0) ? ((rt->ctrl_tx_b * 1000ULL) / up_ms) : rt->ctrl_tx_b;
  uint64_t ctrl_avg_rx_bps
      = (up_ms > 0) ? ((rt->ctrl_rx_b * 1000ULL) / up_ms) : rt->ctrl_rx_b;
  char ctrl_avg_tx_str[32];
  char ctrl_avg_rx_str[32];
  char ctrl_now_tx_str[32];
  char ctrl_now_rx_str[32];
  char ctrl_tx_str[32];
  char ctrl_rx_str[32];
  fmt_rate (ctrl_avg_tx_str, sizeof (ctrl_avg_tx_str), ctrl_avg_tx_bps);
  fmt_rate (ctrl_avg_rx_str, sizeof (ctrl_avg_rx_str), ctrl_avg_rx_bps);
  fmt_rate (ctrl_now_tx_str, sizeof (ctrl_now_tx_str), rt->ctrl_now_tx_bps);
  fmt_rate (ctrl_now_rx_str, sizeof (ctrl_now_rx_str), rt->ctrl_now_rx_bps);
  fmt_size (ctrl_tx_str, sizeof (ctrl_tx_str), rt->ctrl_tx_b);
  fmt_size (ctrl_rx_str, sizeof (ctrl_rx_str), rt->ctrl_rx_b);

  {
    char addr_str[INET6_ADDRSTRLEN] = { 0 };
    fmt_mac (addr_str, sizeof (addr_str), cfg->mac);
    const char *tp_str = cfg->tp_mask == (TP_MASK_UDP | TP_MASK_TCP)
                             ? "udp+tcp"
                             : (cfg->tp_mask == TP_MASK_UDP   ? "udp"
                                : (cfg->tp_mask == TP_MASK_TCP ? "tcp"
                                                               : "none"));
    const char *tm_str = cfg->tap_mode == TAP_MODE_INLINE   ? "inline"
                         : (cfg->tap_mode == TAP_MODE_PIPE ? "pipe"
                                                           : "auto");
    const TapCaps *caps = tap_caps ();
    STATUS_PUT ("node:\n  mac=%s port=%u mtu=%u up=%llus\n"
                "  transport=%s tap=%s p2p=%s auth=%s\n"
                "  cap=%s%s%s%s\n",
                addr_str, (unsigned)cfg->port, (unsigned)cfg->mtu,
                (unsigned long long)(up_ms / 1000ULL), tp_str, tm_str,
                cfg->p2p ? "on" : "off", cfg->auth_ibs ? "ibs" : "psk",
                caps->tcp_gso ? "gso-tcp," : "",
                caps->udp_gso ? "gso-udp," : "",
                caps->sndbuf_ok ? "sndbuf," : "",
                caps->txq_ok ? "txq" : "");
  }

  typedef struct
  {
    uint8_t ip[16];
    uint16_t port;
  } UnmappedEp;
  UnmappedEp *um_arr = NULL;
  size_t um_cap = 0;
  size_t base_need = (rt->cnt > 0) ? (size_t)rt->cnt : 1U;
  if (!loop_arr_rsv ((void **)&um_arr, &um_cap, base_need, sizeof (*um_arr)))
    {
      STATUS_PUT ("status: out of memory while building route tables\n");
      len = (len < cap) ? len : cap;
      return len;
    }

  for (uint32_t re_idx = 0; re_idx < rt->cnt; re_idx++)
    {
      Re *z_re = &rt->re_arr[re_idx];
      if (z_re->r2d != 0 || memcmp (z_re->mac, z_mac, 6) != 0
          || z_re->state == RT_DED)
        continue;
      bool is_dup = false;
      for (int um_idx = 0; um_idx < um_cnt; um_idx++)
        {
          if (memcmp (um_arr[um_idx].ip, z_re->ep_ip, 16) == 0
              && um_arr[um_idx].port == z_re->ep_port)
            {
              is_dup = true;
              break;
            }
        }
      if (!is_dup)
        {
          memcpy (um_arr[um_cnt].ip, z_re->ep_ip, 16);
          um_arr[um_cnt].port = z_re->ep_port;
          um_cnt++;
        }
    }

  {
    const Re **lre = NULL;
    size_t lre_cap = 0;
    if (!loop_arr_rsv ((void **)&lre, &lre_cap, base_need, sizeof (*lre)))
      {
        STATUS_PUT ("status: out of memory while building route tables\n");
        len = (len < cap) ? len : cap;
        free (um_arr);
        return len;
      }
    int l_cnt = 0;
    for (uint32_t li = 0; li < rt->cnt; li++)
      {
        const Re *re = &rt->re_arr[li];
        if (re->r2d != 0 || re->state == RT_DED || mac_is_z (re->mac)
            || memcmp (re->mac, cfg->mac, 6) == 0)
          continue;
        lre[l_cnt++] = re;
      }
    if (l_cnt > 1)
      qsort (lre, (size_t)l_cnt, sizeof (*lre), status_ep_cmp);
    if (l_cnt > 0)
      {
        typedef struct
        {
          char peer[INET6_ADDRSTRLEN];
          char ep[64];
          char st[24];
          char adm[160];
          char mtu[40];
          char rtt[16];
          char loss[16];
          bool sel;
        } LRow;
        LRow *lrows = calloc ((size_t)l_cnt, sizeof (*lrows));
        if (!lrows)
          {
            STATUS_PUT ("status: out of memory while building route "
                        "tables\n");
            len = (len < cap) ? len : cap;
            free (lre);
            free (um_arr);
            return len;
          }
        int w_peer = 4, w_ep = 2, w_lst = 5, w_lmtu = 3,
            w_lrtt = 3, w_lloss = 4;
        int w_ladm = 3;
        for (int k = 0; k < l_cnt; k++)
          {
            const Re *re = lre[k];
            LRow *lr = &lrows[k];
            fmt_mac (lr->peer, sizeof (lr->peer), re->mac);
            fmt_ep (lr->ep, sizeof (lr->ep), re->ep_ip, re->ep_port);
            lr->sel = rt_dir_is_sel (rt, re);
            snprintf (lr->st, sizeof (lr->st), "%s%s",
                      re->state == RT_ACT   ? "active"
                      : re->state == RT_PND ? "pending"
                                            : "via",
                      "");
            {
              AdmSt ast = ADM_UNKNOWN;
              {
                Adm *adm = adm_glob ();
                adm_lock (adm);
                AdmEnt *ae = adm_fnd (adm, re->mac);
                if (ae)
                  {
                    ast = ae->st;
                    snprintf (lr->adm, sizeof (lr->adm),
                              "adm=%s\n        sid=%llx chal=%llu\n        drop: ibs=%llu token=%llu cookie=%llu state=%llu ep-switch=%llu",
                              adm_st_name (ast),
                              (unsigned long long)ae->sid,
                              (unsigned long long)ae->chal_cnt,
                              (unsigned long long)ae->drop_ibs,
                              (unsigned long long)ae->drop_tok,
                              (unsigned long long)ae->drop_ckie,
                              (unsigned long long)ae->drop_state,
                              (unsigned long long)ae->ep_sw);
                  }
                else
                  snprintf (lr->adm, sizeof (lr->adm), "adm=%s",
                            adm_st_name (ast));
                adm_unlock (adm);
              }
            }
            if (re->mtu_ukb > re->mtu_lkg)
              snprintf (lr->mtu, sizeof (lr->mtu), "[%u, %u]",
                        re->mtu_lkg, re->mtu_ukb);
            else
              snprintf (lr->mtu, sizeof (lr->mtu), "%u",
                        rt_dir_mtu_get (rt, re));
            if (re->srtt > 0)
              snprintf (lr->rtt, sizeof (lr->rtt), "%ums", re->srtt >> 3);
            else
              strcpy (lr->rtt, "-");
            uint32_t lpct = 0;
            if (rt_loss_pct_get (re, &lpct))
              snprintf (lr->loss, sizeof (lr->loss), "%u%%", lpct);
            else
              strcpy (lr->loss, "-");
            if ((int)strlen (lr->peer) > w_peer)
              w_peer = (int)strlen (lr->peer);
            if ((int)strlen (lr->ep) > w_ep)
              w_ep = (int)strlen (lr->ep);
            if ((int)strlen (lr->st) > w_lst)
              w_lst = (int)strlen (lr->st);
            if ((int)strlen (lr->adm) > w_ladm)
              w_ladm = (int)strlen (lr->adm);
            if ((int)strlen (lr->mtu) > w_lmtu)
              w_lmtu = (int)strlen (lr->mtu);
            if ((int)strlen (lr->rtt) > w_lrtt)
              w_lrtt = (int)strlen (lr->rtt);
            if ((int)strlen (lr->loss) > w_lloss)
              w_lloss = (int)strlen (lr->loss);
          }
        STATUS_PUT ("peer:\n");
        for (int k = 0; k < l_cnt; k++)
          {
            if (k == 0 || strcmp (lrows[k].peer, lrows[k - 1].peer) != 0)
              STATUS_PUT ("  %s\n", lrows[k].peer);
            STATUS_PUT ("    %svia %s\n        state=%s %s\n        mtu=%s rtt=%s loss=%s\n",
                        lrows[k].sel ? "* " : "  ",
                        lrows[k].ep, lrows[k].st, lrows[k].adm,
                        lrows[k].mtu, lrows[k].rtt, lrows[k].loss);
          }
        free (lrows);
      }
    free (lre);
  }

  RRow *rows = NULL;
  size_t rows_cap = 0;
  RtMap **maps = NULL;
  size_t maps_cap = 0;
  size_t row_need = (size_t)rt->cnt + (size_t)um_cnt + 1U;
  RtMap *map_head = rt_map_all (rt);
  int nmap = 0;
  {
    RtMap *mit = NULL, *mtmp = NULL;
    HASH_ITER (hh, map_head, mit, mtmp)
    nmap++;
  }
  if (!loop_arr_rsv ((void **)&rows, &rows_cap, row_need, sizeof (*rows))
      || !loop_arr_rsv ((void **)&maps, &maps_cap,
                        nmap > 0 ? (size_t)nmap : 1U, sizeof (*maps)))
    {
      STATUS_PUT ("status: out of memory while building route tables\n");
      len = (len < cap) ? len : cap;
      free (rows);
      free (maps);
      free (um_arr);
      return len;
    }
  {
    RtMap *mit = NULL, *mtmp = NULL;
    int mi = 0;
    HASH_ITER (hh, map_head, mit, mtmp)
    maps[mi++] = mit;
  }
  if (nmap > 1)
    qsort (maps, (size_t)nmap, sizeof (*maps), status_map_cmp);

  int r_cnt = 0, act_map_cnt = 0, m_dst = 3, m_path = 4, m_st = 5,
      m_mtu = 3, m_metric = 6, m_rtt = 3, m_loss = 4;
  for (int mi = 0; mi < nmap; mi++)
    {
      RtMap *map = maps[mi];
      if (memcmp (map->mac, cfg->mac, 6) == 0)
        continue;
      Pth *sel = rt_map_pick (rt, map, cfg->p2p);
      if (sel && sel->state == RT_ACT)
        act_map_cnt++;
      int dst_start = r_cnt;
      if (sel && sel->state != RT_DED)
        {
          RRow *row = &rows[r_cnt++];
          fmt_mac (row->dst, sizeof (row->dst), map->mac);
          status_row_fill (row, rt, cfg, map->mac, sel);
        }
      int cand_start = r_cnt;
      for (Pth *p = map->paths; p; p = p->next)
        {
          if (p == sel || p->state == RT_DED || p->r2d == 0)
            continue;
          RRow *row = &rows[r_cnt++];
          if (r_cnt - 1 == dst_start)
            fmt_mac (row->dst, sizeof (row->dst), map->mac);
          else
            row->dst[0] = '\0';
          status_row_fill (row, rt, cfg, map->mac, p);
        }
      if (r_cnt - cand_start > 1)
        qsort (rows + cand_start, (size_t)(r_cnt - cand_start),
               sizeof (*rows), status_row_cmp);
      for (int k = dst_start; k < r_cnt; k++)
        {
          if ((int)strlen (rows[k].dst) > m_dst)
            m_dst = (int)strlen (rows[k].dst);
          if ((int)strlen (rows[k].path) > m_path)
            m_path = (int)strlen (rows[k].path);
          if ((int)strlen (rows[k].st) > m_st)
            m_st = (int)strlen (rows[k].st);
          if ((int)strlen (rows[k].mtu) > m_mtu)
            m_mtu = (int)strlen (rows[k].mtu);
          if ((int)strlen (rows[k].metric_s) > m_metric)
            m_metric = (int)strlen (rows[k].metric_s);
          if ((int)strlen (rows[k].rtt_s) > m_rtt)
            m_rtt = (int)strlen (rows[k].rtt_s);
          if ((int)strlen (rows[k].loss_s) > m_loss)
            m_loss = (int)strlen (rows[k].loss_s);
        }
    }

  for (int um_idx = 0; um_idx < um_cnt; um_idx++)
    {
      RRow *row = &rows[r_cnt++];
      strcpy (row->dst, "-");
      char ip_str[INET6_ADDRSTRLEN];
      const uint8_t *ep_ip = um_arr[um_idx].ip;
      if (ep_ip[0] == 0 && ep_ip[1] == 0 && ep_ip[10] == 0xff
          && ep_ip[11] == 0xff)
        inet_ntop (AF_INET, ep_ip + 12, ip_str, sizeof (ip_str));
      else
        inet_ntop (AF_INET6, ep_ip, ip_str, sizeof (ip_str));
      snprintf (row->path, sizeof (row->path), "- (%s:%u)", ip_str,
                um_arr[um_idx].port);
      strcpy (row->st, "unmapped");
      strcpy (row->mtu, "-");
      strcpy (row->metric_s, "-");
      strcpy (row->rtt_s, "-");
      strcpy (row->loss_s, "-");
      row->metric = RT_F_INF;
      row->rtt = -1;
      row->loss = -1;
      if ((int)strlen (row->dst) > m_dst)
        m_dst = (int)strlen (row->dst);
      if ((int)strlen (row->path) > m_path)
        m_path = (int)strlen (row->path);
      if ((int)strlen (row->st) > m_st)
        m_st = (int)strlen (row->st);
      if ((int)strlen (row->mtu) > m_mtu)
        m_mtu = (int)strlen (row->mtu);
      if ((int)strlen (row->metric_s) > m_metric)
        m_metric = (int)strlen (row->metric_s);
      if ((int)strlen (row->rtt_s) > m_rtt)
        m_rtt = (int)strlen (row->rtt_s);
      if ((int)strlen (row->loss_s) > m_loss)
        m_loss = (int)strlen (row->loss_s);
    }

  STATUS_PUT ("fib: active=%d/%u static=%d unmapped=%d\n", act_map_cnt,
              (uint32_t)rt->cnt, pool->cnt, um_cnt);
  uint64_t udp_drops[4];
  udp_drop_get (udp_drops);
  STATUS_PUT ("ctrl: adv=%llu ping=%llu pong=%llu hp=%llu\n"
              "traffic:\n  now: tx=%s rx=%s\n  avg: tx=%s rx=%s\n"
              "  total: tx=%s rx=%s\n"
              "drop:\n  auth: cookie=%llu ibs=%llu\n"
              "  crypto:\n    replay: known=%llu unknown=%llu\n"
              "    aead: unknown=%llu admitted=%llu probe=%llu\n"
              "  route: pulse=%llu noroute=%llu fwd=%llu\n"
              "  frame: bad=%llu frag=%llu gro=%llu tap=%llu\n"
              "  transport:\n    tcp=%llu\n"
              "    udp: queue=%llu error=%llu xmit=%llu overflow=%llu\n"
              "  other=%llu\n",
              (unsigned long long)rt->adv_tx_cnt,
              (unsigned long long)rt->ping_tx_cnt,
              (unsigned long long)rt->pong_tx_cnt,
              (unsigned long long)rt->hp_tx_cnt,
              ctrl_now_tx_str, ctrl_now_rx_str,
              ctrl_avg_tx_str, ctrl_avg_rx_str,
              ctrl_tx_str, ctrl_rx_str,
              (unsigned long long)rt->ckie_fail_cnt,
              (unsigned long long)rt->ibs_drop_cnt,
              (unsigned long long)rt->rp_kn_drop_cnt,
              (unsigned long long)rt->rp_un_drop_cnt,
              (unsigned long long)rt->aead_un_drop_cnt,
              (unsigned long long)rt->aead_au_drop_cnt,
              (unsigned long long)rt->aead_pr_drop_cnt,
              (unsigned long long)atomic_load_explicit (&g_pulse_none_cnt, memory_order_relaxed),
              (unsigned long long)atomic_load_explicit (&g_fwd_noroute_cnt, memory_order_relaxed),
              (unsigned long long)atomic_load_explicit (&g_fwd_drop_cnt, memory_order_relaxed),
              (unsigned long long)rt->bad_drop_cnt,
              (unsigned long long)frag_drop_get (),
              (unsigned long long)gro_drop_get (),
              (unsigned long long)atomic_load_explicit (&g_tap_drop_cnt, memory_order_relaxed),
              (unsigned long long)tp_drop_get (),
              (unsigned long long)udp_drops[0], (unsigned long long)udp_drops[1],
              (unsigned long long)udp_drops[2], (unsigned long long)udp_drops[3],
              (unsigned long long)rt->oth_drop_cnt);
  {
    Adm *adm = adm_glob ();
    adm_lock (adm);
    if (adm->drop_oth > 0 || adm->chal_oth > 0 || adm->drop_ckie_oth > 0)
      STATUS_PUT ("adm-other: drop=%llu chal=%llu cookie=%llu\n",
                  (unsigned long long)adm->drop_oth,
                  (unsigned long long)adm->chal_oth,
                  (unsigned long long)adm->drop_ckie_oth);
    adm_unlock (adm);
  }
  if (r_cnt > 0)
    {
      STATUS_PUT ("route:\n");
      for (int k = 0; k < r_cnt; k++)
        if (rows[k].dst[0])
          STATUS_PUT ("  %s\n    * via %s\n        metric=%s rtt=%s mtu=%s loss=%s state=%s\n        path=%s\n",
                      rows[k].dst, rows[k].via, rows[k].metric_s,
                      rows[k].rtt_s, rows[k].mtu, rows[k].loss_s, rows[k].st,
                      rows[k].path);
        else
          STATUS_PUT ("      via %s\n        metric=%s rtt=%s mtu=%s loss=%s state=%s\n        path=%s\n",
                      rows[k].via, rows[k].metric_s, rows[k].rtt_s,
                      rows[k].mtu, rows[k].loss_s, rows[k].st, rows[k].path);
    }
#undef STATUS_PUT
  free (rows);
  free (maps);
  free (um_arr);
  return len;
}

size_t
status_buf_bld (char *buf, size_t cap, Rt *rt, const Cfg *cfg, PPool *pool)
{
  return status_emit_core (-1, buf, cap, rt, cfg, pool);
}

void
status_fd_emit (int fd, Rt *rt, const Cfg *cfg, PPool *pool)
{
  (void)status_emit_core (fd, NULL, 0, rt, cfg, pool);
}

void
on_std (int fd, Rt *rt, const Cfg *cfg, PPool *pool)
{
  char cmd_buf[128];
  int r_len = read (fd, cmd_buf, sizeof (cmd_buf) - 1);
  if (r_len <= 0)
    return;
  cmd_buf[r_len] = '\0';
  if (cmd_buf[0] == '\n' || cmd_buf[0] == '\r' || cmd_buf[0] == '\x1b')
    return;
  if (!(strchr (cmd_buf, 's') || strchr (cmd_buf, 'S')))
    return;
  status_fd_emit (STDOUT_FILENO, rt, cfg, pool);
}
