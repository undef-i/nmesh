#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
#include "udp.h"
#include "utils.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
#ifdef __linux__
#include <linux/icmp.h>
#include <linux/icmpv6.h>
#include <linux/errqueue.h>
#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif
#ifndef UDP_GRO
#define UDP_GRO 104
#endif
#endif

static UdpEmsgsizeCallback g_emsg_cb = NULL;
static UdpUnreachCallback g_unr_cb = NULL;
static UdpDrainCallback g_drn_cb = NULL;

static _Atomic uint64_t g_udp_drop_q;
static _Atomic uint64_t g_udp_drop_e;
static _Atomic uint64_t g_udp_drop_x;
static _Atomic uint64_t g_udp_rx_ovf;

void
udp_drop_get (uint64_t out[4])
{
  out[0] = atomic_load_explicit (&g_udp_drop_q, memory_order_relaxed);
  out[1] = atomic_load_explicit (&g_udp_drop_e, memory_order_relaxed);
  out[2] = atomic_load_explicit (&g_udp_drop_x, memory_order_relaxed);
  out[3] = atomic_load_explicit (&g_udp_rx_ovf, memory_order_relaxed);
}

static void
udp_drop_q_note (void)
{
  atomic_fetch_add_explicit (&g_udp_drop_q, 1, memory_order_relaxed);
}

static void
udp_drop_e_note (uint64_t n)
{
  atomic_fetch_add_explicit (&g_udp_drop_e, n, memory_order_relaxed);
}

static void
udp_drop_x_note (uint64_t n)
{
  atomic_fetch_add_explicit (&g_udp_drop_x, n, memory_order_relaxed);
}
#if defined(__linux__) && defined(UDP_SEGMENT)
#define UDP_GSO_MAX_SEGS 64
#define UDP_GSO_MAX_BYTES 65535U
#ifndef SOL_UDP
#define SOL_UDP IPPROTO_UDP
#endif
#else
#define UDP_GSO_MAX_SEGS 64
#endif
#define UDP_RX_SPLIT_MAX 4096
#define UDP_RX_SPLIT_DATA_MAX (64U * 65536U)

static int udp_pend_add (Udp *s, const UdpMsg *m);
static void udp_pend_drop_log (int pr);
static void udp_sock_buf_set (int fd, int opt, int force_opt, int want,
                              const char *name);

#if defined(__linux__) && defined(MSG_ERRQUEUE)
static bool
udp_err_is_ptb (const struct sock_extended_err *e, int family)
{
  if (!e || e->ee_errno != EMSGSIZE || e->ee_info == 0)
    return false;
  if (family == AF_INET)
    return e->ee_origin == SO_EE_ORIGIN_ICMP
           && e->ee_type == ICMP_DEST_UNREACH
           && e->ee_code == ICMP_FRAG_NEEDED;
  if (family == AF_INET6)
    return e->ee_origin == SO_EE_ORIGIN_ICMP6
           && e->ee_type == ICMPV6_PKT_TOOBIG;
  return false;
}
#endif

typedef struct
{
  uint8_t src_ip[16];
  uint16_t src_port;
  uint32_t off;
  uint32_t len;
} UdpRxSeg;

typedef struct
{
  uint8_t dst_ip[16];
  uint16_t mtu;
  uint64_t ts;
  bool is_val;
} UdpEpMtuEnt;

#define UDP_EP_MTU_CACHE_MAX 64
#define UDP_EP_MTU_CACHE_TTL 1000ULL

static UdpEpMtuEnt g_ep_mtu_cache[UDP_EP_MTU_CACHE_MAX];
static pthread_mutex_t g_ep_mtu_mtx = PTHREAD_MUTEX_INITIALIZER;

static void
ip_to_v6m (const uint8_t ip[16], uint8_t out[16])
{
  memcpy (out, ip, 16);
}

static UdpRxSeg *
udp_rx_split_arr_get (Udp *s)
{
  return s ? (UdpRxSeg *)s->rx_split_arr : NULL;
}

static bool
udp_ring_cap_ok (uint32_t cap)
{
  return cap > 0 && (cap & (cap - 1U)) == 0;
}

static bool
udp_pend_rsv (Udp *s, uint32_t need)
{
  if (!s)
    return false;
  if (need > UDP_PND_MAX)
    need = UDP_PND_MAX;
  if (need <= s->pend_cap)
    return true;
  uint32_t old_cap = s->pend_cap;
  uint32_t new_cap = old_cap ? old_cap : UDP_PND_MAX;
  while (new_cap < need)
    {
      if (new_cap > (UINT32_MAX / 2U))
        {
          new_cap = need;
          break;
        }
      new_cap *= 2U;
    }
  if (!udp_ring_cap_ok (new_cap))
    return false;
  UdpPMsg *new_arr = malloc ((size_t)new_cap * sizeof (*new_arr));
  if (!new_arr)
    return false;
  if (s->pend_arr && old_cap > 0)
    {
      uint32_t mask = old_cap - 1U;
      for (uint32_t i = 0; i < s->pend_cnt; i++)
        new_arr[i] = s->pend_arr[(s->pend_head + i) & mask];
      free (s->pend_arr);
    }
  s->pend_arr = new_arr;
  s->pend_cap = new_cap;
  s->pend_head = 0;
  return true;
}

static bool
udp_rx_split_init (Udp *s)
{
  if (!s)
    return false;
  UdpRxSeg *arr = calloc (UDP_RX_SPLIT_MAX, sizeof (*arr));
  if (!arr)
    return false;
  uint8_t *data = malloc (UDP_RX_SPLIT_DATA_MAX);
  if (!data)
    {
      free (arr);
      return false;
    }
  s->rx_split_arr = arr;
  s->rx_split_cap = UDP_RX_SPLIT_MAX;
  s->rx_split_data = data;
  s->rx_split_data_cap = UDP_RX_SPLIT_DATA_MAX;
  return true;
}

static bool
is_err_tns (int re)
{
  return (re == EAGAIN || re == EWOULDBLOCK);
}

static bool
is_err_unr (int re)
{
  return (re == ENETUNREACH || re == EHOSTUNREACH || re == ECONNREFUSED);
}

static int
udp_tx_1 (Udp *s, const UdpMsg *m)
{
  struct sockaddr_in6 addr;
  memset (&addr, 0, sizeof (addr));
  addr.sin6_family = AF_INET6;
  addr.sin6_port = htons (m->dst_port);
  ip_to_v6m (m->dst_ip, addr.sin6_addr.s6_addr);
  struct iovec iov[2];
  iov[0].iov_base = m->data;
  iov[0].iov_len = m->data_len;
  iov[1].iov_base = m->data2;
  iov[1].iov_len = m->data2_len;
  struct msghdr mh;
  memset (&mh, 0, sizeof (mh));
  mh.msg_name = &addr;
  mh.msg_namelen = sizeof (addr);
  mh.msg_iov = iov;
  mh.msg_iovlen = m->data2_len > 0 ? 2 : 1;
  ssize_t tx1 = sendmsg (s->fd, &mh, 0);
  if (tx1 >= 0)
    return 1;
  if (is_err_tns (errno))
    {
      int pr = udp_pend_add (s, m);
      if (pr > 0)
        return 1;
      udp_pend_drop_log (pr);
      return 0;
    }
  if (errno == EMSGSIZE)
    {
      if (g_emsg_cb)
        g_emsg_cb (m->dst_ip, m->dst_port, m->data_len + m->data2_len);
      udp_drop_x_note (1);
      return 0;
    }
  if (is_err_unr (errno))
    {
      if (g_unr_cb)
        g_unr_cb (m->dst_ip, m->dst_port);
      udp_drop_x_note (1);
      return 0;
    }
  if (errno == ENOBUFS)
    {
      udp_drop_e_note (1);
      return 0;
    }
  udp_drop_e_note (1);
  fprintf (stderr, "udp: sendto fallback drop errno=%d\n", errno);
  return 0;
}

static bool
udp_rx_split_add (Udp *s, const uint8_t src_ip[16], uint16_t src_port,
                  const uint8_t *data, size_t data_len)
{
  static uint64_t ovf_log_ts = 0;
  if (!s || !src_ip || !data || data_len > UDP_PL_MAX)
    return false;
  UdpRxSeg *arr = udp_rx_split_arr_get (s);
  if (!arr || !s->rx_split_data || s->rx_split_cnt >= s->rx_split_cap
      || data_len > s->rx_split_data_cap - s->rx_split_data_len)
    {
      atomic_fetch_add_explicit (&g_udp_rx_ovf, 1, memory_order_relaxed);
      uint64_t now = sys_ts ();
      if (now - ovf_log_ts >= 1000ULL)
        {
          fprintf (stderr,
                   "udp: rx split backlog overflow cnt=%u cap=%u bytes=%u len=%zu\n",
                   s ? (unsigned)s->rx_split_cnt : 0U,
                   s ? (unsigned)s->rx_split_cap : 0U,
                   s ? (unsigned)s->rx_split_data_len : 0U, data_len);
          ovf_log_ts = now;
        }
      return false;
    }
  uint32_t off = (s->rx_split_data_head + s->rx_split_data_len)
                 & (s->rx_split_data_cap - 1U);
  uint32_t first = s->rx_split_data_cap - off;
  if (first > data_len)
    first = (uint32_t)data_len;
  memcpy (s->rx_split_data + off, data, first);
  if (data_len > first)
    memcpy (s->rx_split_data, data + first, data_len - first);
  uint32_t idx = (s->rx_split_head + s->rx_split_cnt)
                 & (s->rx_split_cap - 1U);
  memcpy (arr[idx].src_ip, src_ip, 16);
  arr[idx].src_port = src_port;
  arr[idx].off = off;
  arr[idx].len = (uint32_t)data_len;
  s->rx_split_cnt++;
  s->rx_split_data_len += (uint32_t)data_len;
  return true;
}

static int
udp_rx_split_pkt_drn (Udp *s, UdpRxPkt pkt_arr[], int max_cnt)
{
  int out_cnt = 0;
  UdpRxSeg *rx_split_arr = udp_rx_split_arr_get (s);
  if (!s || !rx_split_arr || !pkt_arr || max_cnt <= 0
      || !s->rx_split_drn_bufs)
    return 0;
  while (out_cnt < max_cnt && s->rx_split_cnt > 0)
    {
      UdpRxSeg *seg = &rx_split_arr[s->rx_split_head];
      uint32_t first = s->rx_split_data_cap - seg->off;
      if (first > seg->len)
        first = seg->len;
      memcpy (s->rx_split_drn_bufs[out_cnt], s->rx_split_data + seg->off,
              first);
      if (seg->len > first)
        memcpy (s->rx_split_drn_bufs[out_cnt] + first, s->rx_split_data,
                seg->len - first);
      pkt_arr[out_cnt].data = s->rx_split_drn_bufs[out_cnt];
      pkt_arr[out_cnt].data_len = seg->len;
      memcpy (pkt_arr[out_cnt].src_ip, seg->src_ip, 16);
      pkt_arr[out_cnt].src_port = seg->src_port;
      s->rx_split_data_head = (seg->off + seg->len)
                              & (s->rx_split_data_cap - 1U);
      s->rx_split_data_len -= seg->len;
      s->rx_split_head = (s->rx_split_head + 1U) & (s->rx_split_cap - 1U);
      s->rx_split_cnt--;
      out_cnt++;
    }
  return out_cnt;
}

#if defined(__linux__) && defined(UDP_SEGMENT)
static bool
udp_gso_grp_fit (const UdpMsg *head, const UdpMsg *msg, size_t seg_len,
                 size_t tot_len, int seg_cnt)
{
  if (!head || !msg || seg_len == 0 || seg_cnt >= UDP_GSO_MAX_SEGS)
    return false;
  if (msg->data_len + msg->data2_len != seg_len)
    return false;
  if (msg->dst_port != head->dst_port)
    return false;
  if (memcmp (msg->dst_ip, head->dst_ip, 16) != 0)
    return false;
  if (tot_len + msg->data_len > UDP_GSO_MAX_BYTES)
    return false;
  return true;
}

static bool
udp_gso_has_run (UdpMsg *msgs, int cnt)
{
  for (int i = 1; i < cnt; i++)
    {
      if (msgs[i].data_len + msgs[i].data2_len
              == msgs[i - 1].data_len + msgs[i - 1].data2_len
          && msgs[i].dst_port == msgs[i - 1].dst_port
          && memcmp (msgs[i].dst_ip, msgs[i - 1].dst_ip, 16) == 0)
        return true;
    }
  return false;
}

static int
udp_gso_tx_seq (Udp *s, UdpMsg *msgs, int cnt)
{
  int acc_cnt = 0;
  for (int i = 0; i < cnt;)
    {
      int grp_cnt = 1;
      size_t seg_len = msgs[i].data_len + msgs[i].data2_len;
      size_t tot_len = seg_len;
      while ((i + grp_cnt) < cnt
             && udp_gso_grp_fit (&msgs[i], &msgs[i + grp_cnt], seg_len,
                                 tot_len, grp_cnt))
        {
          tot_len += msgs[i + grp_cnt].data_len + msgs[i + grp_cnt].data2_len;
          grp_cnt++;
        }
      if (grp_cnt < 2 || seg_len == 0)
        {
          int rc = udp_tx_1 (s, &msgs[i]);
          acc_cnt += rc;
          i++;
          continue;
        }

      struct sockaddr_in6 addr;
      memset (&addr, 0, sizeof (addr));
      addr.sin6_family = AF_INET6;
      addr.sin6_port = htons (msgs[i].dst_port);
      ip_to_v6m (msgs[i].dst_ip, addr.sin6_addr.s6_addr);

      struct iovec iov_arr[UDP_GSO_MAX_SEGS * 2];
      int iov_cnt = 0;
      for (int j = 0; j < grp_cnt; j++)
        {
          iov_arr[iov_cnt].iov_base = msgs[i + j].data;
          iov_arr[iov_cnt].iov_len = msgs[i + j].data_len;
          iov_cnt++;
          if (msgs[i + j].data2_len > 0)
            {
              iov_arr[iov_cnt].iov_base = msgs[i + j].data2;
              iov_arr[iov_cnt].iov_len = msgs[i + j].data2_len;
              iov_cnt++;
            }
        }
      char cmsg_buf[CMSG_SPACE (sizeof (uint16_t))];
      memset (cmsg_buf, 0, sizeof (cmsg_buf));
      struct msghdr msg;
      memset (&msg, 0, sizeof (msg));
      msg.msg_name = &addr;
      msg.msg_namelen = sizeof (addr);
      msg.msg_iov = iov_arr;
      msg.msg_iovlen = (size_t)iov_cnt;
      msg.msg_control = cmsg_buf;
      msg.msg_controllen = sizeof (cmsg_buf);

      struct cmsghdr *cmsg = CMSG_FIRSTHDR (&msg);
      cmsg->cmsg_level = SOL_UDP;
      cmsg->cmsg_type = UDP_SEGMENT;
      cmsg->cmsg_len = CMSG_LEN (sizeof (uint16_t));
      *((uint16_t *)CMSG_DATA (cmsg)) = (uint16_t)seg_len;
      msg.msg_controllen = CMSG_SPACE (sizeof (uint16_t));

      ssize_t rc = sendmsg (s->fd, &msg, 0);
      if (rc >= 0)
        {
          acc_cnt += grp_cnt;
          i += grp_cnt;
          continue;
        }

      if (errno == EINVAL || errno == ENOPROTOOPT || errno == EOPNOTSUPP
          || errno == ENOTSUP)
        {
          s->gso_en = false;
          for (int j = 0; j < grp_cnt; j++)
            acc_cnt += udp_tx_1 (s, &msgs[i + j]);
          i += grp_cnt;
          continue;
        }
      if (is_err_tns (errno))
        {
          for (int j = 0; j < grp_cnt; j++)
            {
              int pr = udp_pend_add (s, &msgs[i + j]);
              if (pr > 0)
                acc_cnt++;
              else
                udp_pend_drop_log (pr);
            }
          i += grp_cnt;
          continue;
        }
      if (errno == EMSGSIZE)
        {
          if (g_emsg_cb)
            g_emsg_cb (msgs[i].dst_ip, msgs[i].dst_port, seg_len);
          udp_drop_x_note ((uint64_t)grp_cnt);
          i += grp_cnt;
          continue;
        }
      if (is_err_unr (errno))
        {
          if (g_unr_cb)
            g_unr_cb (msgs[i].dst_ip, msgs[i].dst_port);
          udp_drop_x_note ((uint64_t)grp_cnt);
        }
      else if (errno == ENOBUFS)
        udp_drop_e_note ((uint64_t)grp_cnt);
      else
        {
          udp_drop_e_note ((uint64_t)grp_cnt);
          fprintf (stderr, "udp: gso send drop errno=%d seg=%zu cnt=%d\n",
                   errno, seg_len, grp_cnt);
        }
      i += grp_cnt;
    }
  return acc_cnt;
}

static int
udp_gso_tx (Udp *s, UdpMsg *msgs, int cnt)
{
  static struct mmsghdr msg_arr[BATCH_MAX];
  static struct sockaddr_in6 addr_arr[BATCH_MAX];
  static struct iovec iov_arr[BATCH_MAX * 2];
  static char cmsg_arr[BATCH_MAX][CMSG_SPACE (sizeof (uint16_t))];
  static int grp_bgn[BATCH_MAX];
  static int grp_cnt_arr[BATCH_MAX];

  int grp_total = 0;
  int iov_idx = 0;
  for (int i = 0; i < cnt;)
    {
      int grp_cnt = 1;
      size_t seg_len = msgs[i].data_len + msgs[i].data2_len;
      size_t tot_len = seg_len;
      while ((i + grp_cnt) < cnt
             && udp_gso_grp_fit (&msgs[i], &msgs[i + grp_cnt], seg_len,
                                 tot_len, grp_cnt))
        {
          tot_len += msgs[i + grp_cnt].data_len + msgs[i + grp_cnt].data2_len;
          grp_cnt++;
        }

      int grp_idx = grp_total++;
      grp_bgn[grp_idx] = i;
      grp_cnt_arr[grp_idx] = grp_cnt;
      memset (&addr_arr[grp_idx], 0, sizeof (addr_arr[grp_idx]));
      addr_arr[grp_idx].sin6_family = AF_INET6;
      addr_arr[grp_idx].sin6_port = htons (msgs[i].dst_port);
      ip_to_v6m (msgs[i].dst_ip, addr_arr[grp_idx].sin6_addr.s6_addr);

      memset (&msg_arr[grp_idx], 0, sizeof (msg_arr[grp_idx]));
      msg_arr[grp_idx].msg_hdr.msg_name = &addr_arr[grp_idx];
      msg_arr[grp_idx].msg_hdr.msg_namelen = sizeof (addr_arr[grp_idx]);
      msg_arr[grp_idx].msg_hdr.msg_iov = &iov_arr[iov_idx];

      int grp_iov = 0;
      for (int j = 0; j < grp_cnt; j++)
        {
          iov_arr[iov_idx + grp_iov].iov_base = msgs[i + j].data;
          iov_arr[iov_idx + grp_iov].iov_len = msgs[i + j].data_len;
          grp_iov++;
          if (msgs[i + j].data2_len > 0)
            {
              iov_arr[iov_idx + grp_iov].iov_base = msgs[i + j].data2;
              iov_arr[iov_idx + grp_iov].iov_len = msgs[i + j].data2_len;
              grp_iov++;
            }
        }
      msg_arr[grp_idx].msg_hdr.msg_iovlen = (size_t)grp_iov;

      if (grp_cnt >= 2 && seg_len > 0)
        {
          memset (cmsg_arr[grp_idx], 0, sizeof (cmsg_arr[grp_idx]));
          msg_arr[grp_idx].msg_hdr.msg_control = cmsg_arr[grp_idx];
          msg_arr[grp_idx].msg_hdr.msg_controllen = sizeof (cmsg_arr[grp_idx]);
          struct cmsghdr *cmsg = CMSG_FIRSTHDR (&msg_arr[grp_idx].msg_hdr);
          cmsg->cmsg_level = SOL_UDP;
          cmsg->cmsg_type = UDP_SEGMENT;
          cmsg->cmsg_len = CMSG_LEN (sizeof (uint16_t));
          *((uint16_t *)CMSG_DATA (cmsg)) = (uint16_t)seg_len;
          msg_arr[grp_idx].msg_hdr.msg_controllen
              = CMSG_SPACE (sizeof (uint16_t));
        }

      iov_idx += grp_iov;
      i += grp_cnt;
    }

  int grp_idx = 0;
  int acc_cnt = 0;
  while (grp_idx < grp_total)
    {
      int rc = sendmmsg (s->fd, msg_arr + grp_idx, grp_total - grp_idx, 0);
      if (rc < 0)
        {
          if (errno == EINVAL || errno == ENOPROTOOPT || errno == EOPNOTSUPP
              || errno == ENOTSUP)
            {
              s->gso_en = false;
              return acc_cnt
                     + udp_gso_tx_seq (s, msgs + grp_bgn[grp_idx],
                                       cnt - grp_bgn[grp_idx]);
            }
          if (is_err_tns (errno))
            {
              for (int i = grp_bgn[grp_idx]; i < cnt; i++)
                {
                  int pr = udp_pend_add (s, &msgs[i]);
                  if (pr > 0)
                    acc_cnt++;
                  else
                    udp_pend_drop_log (pr);
                }
              return acc_cnt;
            }
          return acc_cnt
                 + udp_gso_tx_seq (s, msgs + grp_bgn[grp_idx],
                                   cnt - grp_bgn[grp_idx]);
        }
      if (rc == 0)
        break;
      for (int i = 0; i < rc; i++)
        acc_cnt += grp_cnt_arr[grp_idx + i];
      grp_idx += rc;
    }

  if (grp_idx < grp_total)
    {
      for (int i = grp_bgn[grp_idx]; i < cnt; i++)
        {
          udp_pend_drop_log (udp_pend_add (s, &msgs[i]));
        }
    }
  return acc_cnt;
}
#endif

static void
udp_sock_buf_set (int fd, int opt, int force_opt, int want, const char *name)
{
  bool is_ok = false;
#ifdef SO_RCVBUFFORCE
  if (force_opt >= 0
      && setsockopt (fd, SOL_SOCKET, force_opt, &want, sizeof (want)) == 0)
    is_ok = true;
#endif
  if (!is_ok && setsockopt (fd, SOL_SOCKET, opt, &want, sizeof (want)) == 0)
    is_ok = true;
  if (!is_ok)
    {
      fprintf (stderr, "udp: setsockopt %s failed errno=%d\n", name, errno);
      return;
    }
  int got = 0;
  socklen_t got_len = sizeof (got);
  if (getsockopt (fd, SOL_SOCKET, opt, &got, &got_len) == 0)
    {
      fprintf (stderr, "udp: %s actual=%d requested=%d\n", name, got, want);
    }
}

static int
udp_pend_add (Udp *s, const UdpMsg *m)
{
  if (!s || !m)
    return -1;
  if (m->data_len + m->data2_len > UDP_PL_MAX)
    return -1;
  if (!s->pend_arr || s->pend_cnt >= s->pend_cap)
    return 0;
  uint32_t idx = (s->pend_head + s->pend_cnt) & (s->pend_cap - 1U);
  UdpPMsg *pm = &s->pend_arr[idx];
  memcpy (pm->dst_ip, m->dst_ip, 16);
  pm->dst_port = m->dst_port;
  pm->data_len = m->data_len + m->data2_len;
  memcpy (pm->data, m->data, m->data_len);
  if (m->data2_len > 0)
    memcpy (pm->data + m->data_len, m->data2, m->data2_len);
  s->pend_cnt++;
  atomic_store_explicit (&s->pend_want, true, memory_order_relaxed);
  return 1;
}

static void
udp_pend_drop_log (int pr)
{
  udp_drop_q_note ();
  if (pr == 0)
    fprintf (stderr, "udp: pending queue full, drop outgoing packet\n");
  else if (pr < 0)
    fprintf (stderr, "udp: outgoing packet too large to queue, drop\n");
}

static int
udp_pend_fls (Udp *s)
{
  int flush_cnt = 0;
  bool had_pend = s->pend_cnt > 0;
  while (s->pend_cnt > 0)
    {
      UdpPMsg *pm = &s->pend_arr[s->pend_head];
      struct sockaddr_in6 addr;
      memset (&addr, 0, sizeof (addr));
      addr.sin6_family = AF_INET6;
      addr.sin6_port = htons (pm->dst_port);
      ip_to_v6m (pm->dst_ip, addr.sin6_addr.s6_addr);
      ssize_t rc = sendto (s->fd, pm->data, pm->data_len, 0,
                           (struct sockaddr *)&addr, sizeof (addr));
      if (rc < 0)
        {
          if (is_err_tns (errno))
            break;
          if (errno == EMSGSIZE)
            {
              if (g_emsg_cb)
                g_emsg_cb (pm->dst_ip, pm->dst_port, pm->data_len);
              udp_drop_x_note (1);
              s->pend_head = (s->pend_head + 1U) & (s->pend_cap - 1U);
              s->pend_cnt--;
              continue;
            }
          if (is_err_unr (errno))
            {
              if (g_unr_cb)
                g_unr_cb (pm->dst_ip, pm->dst_port);
              udp_drop_x_note (1);
              s->pend_head = (s->pend_head + 1U) & (s->pend_cap - 1U);
              s->pend_cnt--;
              continue;
            }
          udp_drop_e_note (1);
          s->pend_head = (s->pend_head + 1U) & (s->pend_cap - 1U);
          s->pend_cnt--;
          continue;
        }
      s->pend_head = (s->pend_head + 1U) & (s->pend_cap - 1U);
      s->pend_cnt--;
      flush_cnt++;
    }
  atomic_store_explicit (&s->pend_want, s->pend_cnt > 0, memory_order_relaxed);
  if (had_pend && s->pend_cnt == 0 && g_drn_cb)
    g_drn_cb ();
  return flush_cnt;
}

int
udp_init (Udp *s, uint16_t *port)
{
  memset (s, 0, sizeof (*s));
  s->fd = -1;
  atomic_store_explicit (&s->pend_want, false, memory_order_relaxed);
  if (pthread_mutex_init (&s->tx_mtx, NULL) != 0)
    return -1;
  s->gso_en = true;
  s->gro_en = false;
  if (!udp_pend_rsv (s, UDP_PND_MAX) || !udp_rx_split_init (s))
    {
      udp_free (s);
      return -1;
    }
  s->fd = socket (AF_INET6, SOCK_DGRAM, 0);
  if (s->fd < 0)
    {
      pthread_mutex_destroy (&s->tx_mtx);
      return -1;
    }
  int rx_buf = 67108864;
  int sndbuf = 67108864;
  udp_sock_buf_set (s->fd, SO_RCVBUF,
#ifdef SO_RCVBUFFORCE
                    SO_RCVBUFFORCE,
#else
                    -1,
#endif
                    rx_buf, "so_rcvbuf");
  udp_sock_buf_set (s->fd, SO_SNDBUF,
#ifdef SO_SNDBUFFORCE
                    SO_SNDBUFFORCE,
#else
                    -1,
#endif
                    sndbuf, "so_sndbuf");
  int off = 0;
  if (setsockopt (s->fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof (off)) < 0)
    {
      perror ("udp: setsockopt ipv6_v6only failed");
    }
#if defined(IP_MTU_DISCOVER) && defined(IP_PMTUDISC_WANT)
  {
    int pmtu4 = IP_PMTUDISC_WANT;
    if (setsockopt (s->fd, IPPROTO_IP, IP_MTU_DISCOVER, &pmtu4, sizeof (pmtu4))
        < 0)
      {
        perror ("udp: setsockopt ip_mtu_discover failed");
      }
  }
#endif
#if defined(IP_RECVERR)
  {
    int on = 1;
    if (setsockopt (s->fd, IPPROTO_IP, IP_RECVERR, &on, sizeof (on)) < 0)
      {
        perror ("udp: setsockopt ip_recverr failed");
      }
  }
#endif
#if defined(IPV6_MTU_DISCOVER) && defined(IPV6_PMTUDISC_WANT)
  {
    int pmtu6 = IPV6_PMTUDISC_WANT;
    if (setsockopt (s->fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER, &pmtu6,
                    sizeof (pmtu6))
        < 0)
      {
        perror ("udp: setsockopt ipv6_mtu_discover failed");
      }
  }
#endif
#if defined(IPV6_RECVERR)
  {
    int on = 1;
    if (setsockopt (s->fd, IPPROTO_IPV6, IPV6_RECVERR, &on, sizeof (on)) < 0)
      {
        perror ("udp: setsockopt ipv6_recverr failed");
      }
  }
#endif
#if defined(IPV6_DONTFRAG)
  {
    int df = 1;
    if (setsockopt (s->fd, IPPROTO_IPV6, IPV6_DONTFRAG, &df, sizeof (df)) < 0)
      {
        perror ("udp: setsockopt ipv6_dontfrag failed");
      }
  }
#endif
#if defined(__linux__) && defined(UDP_GRO)
  {
    int gro = 1;
    if (setsockopt (s->fd, IPPROTO_UDP, UDP_GRO, &gro, sizeof (gro)) == 0)
      s->gro_en = true;
      s->rx_gro_cap = 8;
  }
#endif
  s->rx_split_drn_bufs = malloc (64 * sizeof (*s->rx_split_drn_bufs));
  if (!s->rx_split_arr || !s->rx_split_drn_bufs)
    {
      udp_free (s);
      return -1;
    }
  if (s->gro_en)
    {
      s->gro_buf_arr = malloc (32 * sizeof (*s->gro_buf_arr));
      if (!s->gro_buf_arr)
        {
          udp_free (s);
          return -1;
        }
    }
  else
    {
      s->rx_buf_arr = malloc (64 * sizeof (*s->rx_buf_arr));
      if (!s->rx_buf_arr)
        {
          udp_free (s);
          return -1;
        }
    }
  struct sockaddr_in6 addr;
  memset (&addr, 0, sizeof (addr));
  addr.sin6_family = AF_INET6;
  addr.sin6_port = htons (*port);
  addr.sin6_addr = in6addr_any;
  if (bind (s->fd, (struct sockaddr *)&addr, sizeof (addr)) < 0)
    {
      close (s->fd);
      s->fd = -1;
      pthread_mutex_destroy (&s->tx_mtx);
      return -1;
    }
  int flags = fcntl (s->fd, F_GETFL, 0);
  if (flags >= 0)
    fcntl (s->fd, F_SETFL, flags | O_NONBLOCK);
  socklen_t len = sizeof (addr);
  if (getsockname (s->fd, (struct sockaddr *)&addr, &len) == 0)
    {
      *port = ntohs (addr.sin6_port);
    }
  return 0;
}

void
udp_free (Udp *s)
{
  if (!s)
    return;
  free (s->pend_arr);
  s->pend_arr = NULL;
  s->pend_cap = 0;
  UdpRxSeg *rx_split_arr = udp_rx_split_arr_get (s);
  if (rx_split_arr)
    {
      free (rx_split_arr);
      s->rx_split_arr = NULL;
      s->rx_split_cap = 0;
  free (s->rx_split_data);
  s->rx_split_data = NULL;
  s->rx_split_data_cap = 0;
  s->rx_split_data_head = 0;
  s->rx_split_data_len = 0;
    }
  free (s->rx_split_drn_bufs);
  s->rx_split_drn_bufs = NULL;
  free (s->rx_buf_arr);
  s->rx_buf_arr = NULL;
  free (s->gro_buf_arr);
  s->gro_buf_arr = NULL;
  s->rx_split_head = 0;
  s->rx_split_cnt = 0;
  if (s->fd >= 0)
    {
      close (s->fd);
      s->fd = -1;
    }
  pthread_mutex_destroy (&s->tx_mtx);
}

static int
udp_tx_arr_lckd (Udp *s, UdpMsg *msgs, int cnt)
{
  if (cnt <= 0)
    return 0;
  if (cnt > BATCH_MAX)
    cnt = BATCH_MAX;
  (void)udp_pend_fls (s);
  if (s->pend_cnt > 0)
    {
      int acc_cnt = 0;
      for (int i = 0; i < cnt; i++)
        {
          int pr = udp_pend_add (s, &msgs[i]);
          if (pr <= 0)
            {
              udp_pend_drop_log (pr);
              continue;
            }
          acc_cnt++;
        }
      return acc_cnt;
    }
#if defined(__linux__) && defined(UDP_SEGMENT)
  if (s->gso_en && udp_gso_has_run (msgs, cnt))
    return udp_gso_tx (s, msgs, cnt);
#endif
  static struct mmsghdr msg_arr[BATCH_MAX];
  static struct sockaddr_in6 addr_arr[BATCH_MAX];
  static struct iovec iovs[BATCH_MAX * 2];
  for (int i = 0; i < cnt; i++)
    {
      memset (&addr_arr[i], 0, sizeof (addr_arr[i]));
      addr_arr[i].sin6_family = AF_INET6;
      addr_arr[i].sin6_port = htons (msgs[i].dst_port);
      ip_to_v6m (msgs[i].dst_ip, addr_arr[i].sin6_addr.s6_addr);
      iovs[i * 2].iov_base = msgs[i].data;
      iovs[i * 2].iov_len = msgs[i].data_len;
      iovs[i * 2 + 1].iov_base = msgs[i].data2;
      iovs[i * 2 + 1].iov_len = msgs[i].data2_len;
      memset (&msg_arr[i], 0, sizeof (msg_arr[i]));
      msg_arr[i].msg_hdr.msg_name = &addr_arr[i];
      msg_arr[i].msg_hdr.msg_namelen = sizeof (addr_arr[i]);
      msg_arr[i].msg_hdr.msg_iov = &iovs[i * 2];
      msg_arr[i].msg_hdr.msg_iovlen = msgs[i].data2_len > 0 ? 2 : 1;
    }
  int tx_cnt = 0;
  while (tx_cnt < cnt)
    {
      int rc = sendmmsg (s->fd, msg_arr + tx_cnt, cnt - tx_cnt, 0);
      if (rc < 0)
        {
          if (is_err_tns (errno))
            break;
          int acc_cnt = tx_cnt;
          for (int i = tx_cnt; i < cnt; i++)
            {
              acc_cnt += udp_tx_1 (s, &msgs[i]);
            }
          return acc_cnt;
        }
      if (rc == 0)
        break;
      tx_cnt += rc;
    }
  int acc_cnt = tx_cnt;
  for (int i = tx_cnt; i < cnt; i++)
    {
      int pr = udp_pend_add (s, &msgs[i]);
      if (pr > 0)
        acc_cnt++;
      else
        udp_pend_drop_log (pr);
    }
  return acc_cnt;
}

int
udp_tx_arr (Udp *s, UdpMsg *msgs, int cnt)
{
  if (!s)
    return -1;
  pthread_mutex_lock (&s->tx_mtx);
  int rc = udp_tx_arr_lckd (s, msgs, cnt);
  pthread_mutex_unlock (&s->tx_mtx);
  return rc;
}

int
udp_rx_pkt_arr (Udp *s, UdpRxPkt pkt_arr[], int m_cnt)
{
  if (!s)
    return -1;
  if (m_cnt <= 0)
    return 0;
  if (m_cnt > BATCH_MAX)
    m_cnt = BATCH_MAX;
  int out_cnt = udp_rx_split_pkt_drn (s, pkt_arr, m_cnt > 64 ? 64 : m_cnt);
  if (out_cnt >= m_cnt)
    return out_cnt;
  if (!s->gro_en)
    {
      static struct mmsghdr msg_arr[BATCH_MAX];
      static struct sockaddr_in6 addr_arr[BATCH_MAX];
      static struct iovec iovs[BATCH_MAX];
      static bool is_init = false;
      if (!is_init)
        {
          for (int i = 0; i < BATCH_MAX; i++)
            {
              memset (&addr_arr[i], 0, sizeof (addr_arr[i]));
              memset (&msg_arr[i], 0, sizeof (msg_arr[i]));
              msg_arr[i].msg_hdr.msg_name = &addr_arr[i];
              msg_arr[i].msg_hdr.msg_namelen = sizeof (addr_arr[i]);
              msg_arr[i].msg_hdr.msg_iov = &iovs[i];
              msg_arr[i].msg_hdr.msg_iovlen = 1;
            }
          is_init = true;
        }
      int want = m_cnt > 64 ? 64 : m_cnt;
      for (int i = out_cnt; i < want; i++)
        {
          iovs[i].iov_base = s->rx_buf_arr[i];
          iovs[i].iov_len = UDP_PL_MAX;
          msg_arr[i].msg_hdr.msg_namelen = sizeof (addr_arr[i]);
          msg_arr[i].msg_hdr.msg_flags = 0;
          msg_arr[i].msg_len = 0;
        }
      int rx_cnt = recvmmsg (s->fd, msg_arr + out_cnt, want - out_cnt,
                             MSG_DONTWAIT, NULL);
      if (rx_cnt < 0)
        {
          if (errno == EAGAIN || errno == EWOULDBLOCK)
            return out_cnt;
          return (out_cnt > 0) ? out_cnt : -1;
        }
      for (int i = 0; i < rx_cnt; i++)
        {
          int idx = out_cnt + i;
          pkt_arr[idx].data = s->rx_buf_arr[idx];
          pkt_arr[idx].data_len = msg_arr[idx].msg_len;
          memcpy (pkt_arr[idx].src_ip, addr_arr[idx].sin6_addr.s6_addr, 16);
          pkt_arr[idx].src_port = ntohs (addr_arr[idx].sin6_port);
        }
      return out_cnt + rx_cnt;
    }

  static struct mmsghdr gro_msg_arr[BATCH_MAX];
  static struct sockaddr_in6 gro_addr_arr[BATCH_MAX];
  static struct iovec gro_iovs[BATCH_MAX];
  static char gro_cmsg_arr[BATCH_MAX][CMSG_SPACE (sizeof (uint16_t))];
  static bool gro_init = false;
  if (!gro_init)
    {
      for (int i = 0; i < BATCH_MAX; i++)
        {
          memset (&gro_addr_arr[i], 0, sizeof (gro_addr_arr[i]));
          memset (&gro_msg_arr[i], 0, sizeof (gro_msg_arr[i]));
          gro_msg_arr[i].msg_hdr.msg_name = &gro_addr_arr[i];
          gro_msg_arr[i].msg_hdr.msg_namelen = sizeof (gro_addr_arr[i]);
          gro_msg_arr[i].msg_hdr.msg_iov = &gro_iovs[i];
          gro_msg_arr[i].msg_hdr.msg_iovlen = 1;
        }
      gro_init = true;
    }
  int gro_want = m_cnt - out_cnt;
  if (s->rx_gro_cap > 0 && gro_want > s->rx_gro_cap)
    gro_want = s->rx_gro_cap;
  int out_bgn = out_cnt;
  uint32_t split_bgn = s->rx_split_cnt;
  for (int i = 0; i < gro_want; i++)
    {
      gro_iovs[i].iov_base = s->gro_buf_arr[i];
      gro_iovs[i].iov_len = sizeof (s->gro_buf_arr[i]);
      gro_msg_arr[i].msg_hdr.msg_namelen = sizeof (gro_addr_arr[i]);
      gro_msg_arr[i].msg_hdr.msg_flags = 0;
      gro_msg_arr[i].msg_hdr.msg_control = gro_cmsg_arr[i];
      gro_msg_arr[i].msg_hdr.msg_controllen = sizeof (gro_cmsg_arr[i]);
      gro_msg_arr[i].msg_len = 0;
    }
  int rx_cnt = recvmmsg (s->fd, gro_msg_arr, gro_want, MSG_DONTWAIT, NULL);
  if (rx_cnt < 0)
    {
      if (errno == EAGAIN || errno == EWOULDBLOCK)
        return out_cnt;
      return (out_cnt > 0) ? out_cnt : -1;
    }
  for (int i = 0; i < rx_cnt; i++)
    {
      size_t pkt_len = gro_msg_arr[i].msg_len;
      uint16_t seg_len = 0;
      for (struct cmsghdr *cmsg = CMSG_FIRSTHDR (&gro_msg_arr[i].msg_hdr);
           cmsg != NULL; cmsg = CMSG_NXTHDR (&gro_msg_arr[i].msg_hdr, cmsg))
        {
#if defined(__linux__) && defined(UDP_GRO)
          if (cmsg->cmsg_level == IPPROTO_UDP && cmsg->cmsg_type == UDP_GRO
              && cmsg->cmsg_len >= CMSG_LEN (sizeof (uint16_t)))
            {
              seg_len = *((uint16_t *)CMSG_DATA (cmsg));
            }
#endif
        }
      uint8_t src_ip[16];
      memcpy (src_ip, gro_addr_arr[i].sin6_addr.s6_addr, 16);
      uint16_t src_port = ntohs (gro_addr_arr[i].sin6_port);
      if (seg_len == 0)
        {
          if (pkt_len > UDP_PL_MAX)
            continue;
          if (out_cnt < m_cnt)
            {
              pkt_arr[out_cnt].data = s->gro_buf_arr[i];
              pkt_arr[out_cnt].data_len = pkt_len;
              memcpy (pkt_arr[out_cnt].src_ip, src_ip, 16);
              pkt_arr[out_cnt].src_port = src_port;
              out_cnt++;
            }
          else
            {
              (void)udp_rx_split_add (s, src_ip, src_port, s->gro_buf_arr[i],
                                      pkt_len);
            }
          continue;
        }
      if (seg_len > UDP_PL_MAX)
        continue;
      for (size_t off = 0; off < pkt_len;)
        {
          size_t chunk_len = pkt_len - off;
          if (chunk_len > seg_len)
            chunk_len = seg_len;
          if (out_cnt < m_cnt)
            {
              pkt_arr[out_cnt].data = s->gro_buf_arr[i] + off;
              pkt_arr[out_cnt].data_len = chunk_len;
              memcpy (pkt_arr[out_cnt].src_ip, src_ip, 16);
              pkt_arr[out_cnt].src_port = src_port;
              out_cnt++;
            }
          else
            {
              if (!udp_rx_split_add (s, src_ip, src_port,
                                     s->gro_buf_arr[i] + off,
                                     chunk_len))
                break;
            }
          off += chunk_len;
        }
    }
  if (rx_cnt > 0)
    {
      int produced = (out_cnt - out_bgn)
                     + (int)(s->rx_split_cnt - split_bgn);
      if (produced > 0)
        {
          int cap = (m_cnt * rx_cnt) / produced;
          if (cap < 1)
            cap = 1;
          if (cap > 32)
            cap = 32;
          s->rx_gro_cap = cap;
        }
    }
  return out_cnt;
}

int
udp_tx (Udp *s, const uint8_t dst_ip[16], uint16_t dst_port,
        const uint8_t *data, size_t data_len)
{
  UdpMsg msg;
  memcpy (msg.dst_ip, dst_ip, 16);
  msg.dst_port = dst_port;
  msg.data = (uint8_t *)data;
  msg.data_len = data_len;
  msg.data2 = NULL;
  msg.data2_len = 0;
  return udp_tx_arr (s, &msg, 1);
}

void
udp_emsg_cb_set (UdpEmsgsizeCallback cb)
{
  g_emsg_cb = cb;
}

void
udp_unr_cb_set (UdpUnreachCallback cb)
{
  g_unr_cb = cb;
}

void
udp_drn_cb_set (UdpDrainCallback cb)
{
  g_drn_cb = cb;
}

bool
udp_w_want (Udp *s)
{
  if (!s)
    return false;
  return atomic_load_explicit (&s->pend_want, memory_order_relaxed);
}

bool
udp_rx_pending (const Udp *s)
{
  return s && s->rx_split_cnt > 0;
}

int
udp_w_hnd (Udp *s)
{
  if (!s)
    return -1;
  pthread_mutex_lock (&s->tx_mtx);
  int rc = udp_pend_fls (s);
  pthread_mutex_unlock (&s->tx_mtx);
  return rc;
}

uint16_t
udp_host_mtu_max (void)
{
  struct ifaddrs *ifaddr, *ifa;
  if (getifaddrs (&ifaddr) != 0)
    return 0;
  int max_mtu = 0;
  int fd = socket (AF_INET, SOCK_DGRAM, 0);
  if (fd >= 0)
    {
      for (ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next)
        {
          if (!ifa->ifa_addr)
            continue;
          if ((ifa->ifa_flags & IFF_UP) == 0)
            continue;
          if ((ifa->ifa_flags & IFF_LOOPBACK) != 0)
            continue;
          if (ifa->ifa_addr->sa_family == AF_INET
              || ifa->ifa_addr->sa_family == AF_INET6)
            {
              struct ifreq ifr;
              memset (&ifr, 0, sizeof (ifr));
              strncpy (ifr.ifr_name, ifa->ifa_name, IFNAMSIZ - 1);
              if (ioctl (fd, SIOCGIFMTU, &ifr) == 0)
                {
                  if (ifr.ifr_mtu > max_mtu)
                    max_mtu = ifr.ifr_mtu;
                }
            }
        }
      close (fd);
    }
  freeifaddrs (ifaddr);
  return (uint16_t)max_mtu;
}

uint16_t
udp_ep_mtu_get (const uint8_t dst_ip[16])
{
  if (!dst_ip)
    return 0;
  uint32_t h = 5381;
  for (int i = 0; i < 16; i++)
    h = ((h << 5) + h) + dst_ip[i];
  int slot = (int)(h & (UDP_EP_MTU_CACHE_MAX - 1));
  uint64_t now = sys_ts ();
  pthread_mutex_lock (&g_ep_mtu_mtx);
  UdpEpMtuEnt *ent = &g_ep_mtu_cache[slot];
  if (ent->is_val && memcmp (ent->dst_ip, dst_ip, 16) == 0
      && now <= ent->ts + UDP_EP_MTU_CACHE_TTL)
    {
      uint16_t mtu = ent->mtu;
      pthread_mutex_unlock (&g_ep_mtu_mtx);
      return mtu;
    }
  pthread_mutex_unlock (&g_ep_mtu_mtx);
  uint16_t mtu = 0;
  int is_v4m = (dst_ip[0] == 0 && dst_ip[1] == 0 && dst_ip[2] == 0
                && dst_ip[3] == 0 && dst_ip[4] == 0 && dst_ip[5] == 0
                && dst_ip[6] == 0 && dst_ip[7] == 0 && dst_ip[8] == 0
                && dst_ip[9] == 0 && dst_ip[10] == 0xff && dst_ip[11] == 0xff);
  if (is_v4m)
    {
      int fd4 = socket (AF_INET, SOCK_DGRAM, 0);
      if (fd4 < 0)
        goto out;
      struct sockaddr_in sa4;
      memset (&sa4, 0, sizeof (sa4));
      sa4.sin_family = AF_INET;
      sa4.sin_port = htons (53);
      memcpy (&sa4.sin_addr, dst_ip + 12, 4);
      if (connect (fd4, (struct sockaddr *)&sa4, sizeof (sa4)) == 0)
        {
          int mtu4 = 0;
          socklen_t len4 = sizeof (mtu4);
          if (getsockopt (fd4, IPPROTO_IP, IP_MTU, &mtu4, &len4) == 0
              && mtu4 > 0)
            {
              mtu = (uint16_t)mtu4;
            }
        }
      close (fd4);
      goto out;
    }

  int fd6 = socket (AF_INET6, SOCK_DGRAM, 0);
  if (fd6 < 0)
    goto out;
  struct sockaddr_in6 sa6;
  memset (&sa6, 0, sizeof (sa6));
  sa6.sin6_family = AF_INET6;
  sa6.sin6_port = htons (53);
  memcpy (sa6.sin6_addr.s6_addr, dst_ip, 16);
  if (connect (fd6, (struct sockaddr *)&sa6, sizeof (sa6)) == 0)
    {
      int mtu6 = 0;
      socklen_t len6 = sizeof (mtu6);
      if (getsockopt (fd6, IPPROTO_IPV6, IPV6_MTU, &mtu6, &len6) == 0
          && mtu6 > 0)
        {
          mtu = (uint16_t)mtu6;
        }
    }
  close (fd6);
 out:
  if (mtu > 0)
    {
      pthread_mutex_lock (&g_ep_mtu_mtx);
      memcpy (ent->dst_ip, dst_ip, 16);
      ent->mtu = mtu;
      ent->ts = now;
      ent->is_val = true;
      pthread_mutex_unlock (&g_ep_mtu_mtx);
    }
  return mtu;
}

int
udp_err_rd (Udp *s, uint8_t dst_ip[16], uint16_t *dst_port, uint16_t *mtu)
{
#if defined(__linux__) && defined(MSG_ERRQUEUE)
  if (!s || s->fd < 0 || !dst_ip || !dst_port || !mtu)
    return -1;
  uint8_t data[1];
  struct iovec iov;
  memset (&iov, 0, sizeof (iov));
  iov.iov_base = data;
  iov.iov_len = sizeof (data);
  uint8_t cbuf[512];
  struct sockaddr_storage name;
  memset (&name, 0, sizeof (name));
  struct msghdr msg;
  memset (&msg, 0, sizeof (msg));
  msg.msg_name = &name;
  msg.msg_namelen = sizeof (name);
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = cbuf;
  msg.msg_controllen = sizeof (cbuf);
  ssize_t rc = recvmsg (s->fd, &msg, MSG_ERRQUEUE | MSG_DONTWAIT);
  if (rc < 0)
    return -1;
  uint16_t m = 0;
  bool has_mtu = false;
  for (struct cmsghdr *c = CMSG_FIRSTHDR (&msg); c; c = CMSG_NXTHDR (&msg, c))
    {
      if (c->cmsg_level != IPPROTO_IP && c->cmsg_level != IPPROTO_IPV6)
        continue;
#if defined(IP_RECVERR)
      if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_RECVERR)
        {
          struct sock_extended_err *e
              = (struct sock_extended_err *)CMSG_DATA (c);
          if (udp_err_is_ptb (e, AF_INET))
            {
              m = (uint16_t)e->ee_info;
              has_mtu = true;
            }
        }
#endif
#if defined(IPV6_RECVERR)
      if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_RECVERR)
        {
          struct sock_extended_err *e
              = (struct sock_extended_err *)CMSG_DATA (c);
          if (udp_err_is_ptb (e, AF_INET6))
            {
              m = (uint16_t)e->ee_info;
              has_mtu = true;
            }
        }
#endif
    }
  if (!has_mtu)
    return -1;
  if (name.ss_family == AF_INET6)
    {
      struct sockaddr_in6 *sa6 = (struct sockaddr_in6 *)&name;
      memcpy (dst_ip, sa6->sin6_addr.s6_addr, 16);
      *dst_port = ntohs (sa6->sin6_port);
    }
  else if (name.ss_family == AF_INET)
    {
      struct sockaddr_in *sa4 = (struct sockaddr_in *)&name;
      memset (dst_ip, 0, 16);
      dst_ip[10] = 0xff;
      dst_ip[11] = 0xff;
      memcpy (dst_ip + 12, &sa4->sin_addr, 4);
      *dst_port = ntohs (sa4->sin_port);
    }
  else
    {
      return -1;
    }
  *mtu = m;
  return 0;
#else
  (void)s;
  (void)dst_ip;
  (void)dst_port;
  (void)mtu;
  return -1;
#endif
}
