#include "gro.h"
#include "tap.h"
#include "utils.h"
#include <arpa/inet.h>
#include <errno.h>
#include <linux/virtio_net.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/uio.h>
#include <unistd.h>
#include <stdatomic.h>

static _Atomic uint64_t g_gro_drop_cnt;

uint64_t
gro_drop_get (void)
{
  return atomic_load_explicit (&g_gro_drop_cnt, memory_order_relaxed);
}

#define GRO_MAX_SZ 65535U
#define GRO_SEG_MAX 128U
#define GRO_SLOTS 32
#define GRO_PROTO_TCP 6
#define GRO_PROTO_UDP 17

typedef struct
{
  uint8_t buf[GRO_MAX_SZ + 256];
  uint8_t hdr[256];
  struct iovec iov[GRO_SEG_MAX];
  size_t len;
  uint32_t seg_cnt;
  bool zc;
  uint8_t src_ip[16];
  uint8_t dst_ip[16];
  uint16_t sport;
  uint16_t dport;
  uint32_t nxt_seq;
  uint16_t gso_sz;
  uint8_t mac_hl;
  uint8_t ip_hl;
  uint8_t l4_hl;
  uint8_t proto;
  bool is_v6;
} GroEnt;

static GroEnt g_gro[GRO_SLOTS];
_Static_assert (GRO_SLOTS <= 32, "GRO slots must fit the active mask");
static uint32_t g_active[2][2];

static uint32_t
gro_active_slots (void)
{
  return g_active[0][0] | g_active[0][1] | g_active[1][0] | g_active[1][1];
}

static inline uint16_t
u16_be_rd (const uint8_t *p)
{
  return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static inline void
u16_be_wr (uint8_t *p, uint16_t v)
{
  p[0] = (uint8_t)(v >> 8);
  p[1] = (uint8_t)(v & 0xffU);
}

static inline uint32_t
u32_be_rd (const uint8_t *p)
{
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
         | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}


static uint32_t
csum_add (uint32_t sum, const uint8_t *buf, size_t len)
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
csum_fold (uint32_t sum)
{
  while ((sum >> 16) != 0)
    sum = (sum & 0xffffU) + (sum >> 16);
  return (uint16_t)(~sum & 0xffffU);
}

static uint16_t
csum_fold_part (uint32_t sum)
{
  while ((sum >> 16) != 0)
    sum = (sum & 0xffffU) + (sum >> 16);
  return (uint16_t)(sum & 0xffffU);
}

static uint16_t
ip4_hdr_sum (const uint8_t *ip4, size_t ip_hl)
{
  uint32_t sum = 0;
  for (size_t i = 0; i < ip_hl; i += 2)
    {
      if (i == 10)
        continue;
      sum += ((uint32_t)ip4[i] << 8) | ip4[i + 1];
    }
  return csum_fold (sum);
}

static void
gro_sum_prep (GroEnt *gro)
{
  uint8_t *l3 = (gro->zc ? gro->hdr : gro->buf) + gro->mac_hl;
  uint8_t *l4 = l3 + gro->ip_hl;
  size_t l4_len = gro->len - gro->mac_hl - gro->ip_hl;
  if (gro->is_v6)
    {
      u16_be_wr (l3 + 4, (uint16_t)l4_len);
      uint32_t sum = csum_add (0, l3 + 8, 32);
      sum += (uint32_t)((l4_len >> 16) & 0xffffU);
      sum += (uint32_t)(l4_len & 0xffffU);
      sum += gro->proto;
      if (gro->proto == GRO_PROTO_TCP)
        u16_be_wr (l4 + 16, csum_fold_part (sum));
      else
        {
          u16_be_wr (l4 + 4, (uint16_t)l4_len);
          u16_be_wr (l4 + 6, csum_fold_part (sum));
        }
      return;
    }

  u16_be_wr (l3 + 2, (uint16_t)(gro->ip_hl + l4_len));
  l3[10] = 0;
  l3[11] = 0;
  u16_be_wr (l3 + 10, ip4_hdr_sum (l3, gro->ip_hl));
  uint32_t sum = csum_add (0, l3 + 12, 8);
  sum += gro->proto;
  sum += (uint16_t)l4_len;
  if (gro->proto == GRO_PROTO_TCP)
    u16_be_wr (l4 + 16, csum_fold_part (sum));
  else
    {
      u16_be_wr (l4 + 4, (uint16_t)l4_len);
      u16_be_wr (l4 + 6, csum_fold_part (sum));
    }
}

static void
gro_ent_fls (int tap_fd, int slot)
{
  GroEnt *gro = &g_gro[slot];
  gro_sum_prep (gro);

  struct virtio_net_hdr vh;
  memset (&vh, 0, sizeof (vh));
  vh.flags = VIRTIO_NET_HDR_F_NEEDS_CSUM;
  if (gro->proto == GRO_PROTO_TCP)
    {
      vh.gso_type = gro->is_v6 ? VIRTIO_NET_HDR_GSO_TCPV6
                               : VIRTIO_NET_HDR_GSO_TCPV4;
      vh.csum_offset = 16;
    }
  else
    {
      vh.gso_type = VIRTIO_NET_HDR_GSO_UDP_L4;
      vh.csum_offset = 6;
    }
  vh.hdr_len = (uint16_t)(gro->mac_hl + gro->ip_hl + gro->l4_hl);
  vh.gso_size = gro->gso_sz;
  vh.csum_start = (uint16_t)(gro->mac_hl + gro->ip_hl);

  struct iovec iov[2 + GRO_SEG_MAX];
  iov[0].iov_base = &vh;
  iov[0].iov_len = sizeof (vh);
  int iov_cnt;
  if (gro->zc)
    {
      size_t hdr_len = (size_t)gro->mac_hl + gro->ip_hl + gro->l4_hl;
      memcpy (gro->buf, gro->hdr, hdr_len);
      size_t off = hdr_len;
      for (uint32_t i = 0; i < gro->seg_cnt; i++)
        {
          memcpy (gro->buf + off, gro->iov[i].iov_base, gro->iov[i].iov_len);
          off += gro->iov[i].iov_len;
        }
      iov[1].iov_base = gro->buf;
      iov[1].iov_len = gro->len;
      iov_cnt = 2;
    }
  else
    {
      iov[1].iov_base = gro->buf;
      iov[1].iov_len = gro->len;
      iov_cnt = 2;
    }
  if (!tap_writev_all (tap_fd, iov, iov_cnt))
    {
      atomic_fetch_add_explicit (&g_gro_drop_cnt, 1, memory_order_relaxed);
      fprintf (stderr, "gro: gso write failed errno=%d\n", errno);
    }
  g_active[gro->is_v6][gro->proto == GRO_PROTO_UDP] &= ~(1U << slot);
  gro->seg_cnt = 0;
  gro->zc = false;
}

static void
gro_fls_slots (int tap_fd, uint32_t slots)
{
  while (slots)
    {
      int slot = __builtin_ctz (slots);
      slots &= slots - 1U;
      gro_ent_fls (tap_fd, slot);
    }
}

static void
gro_fls_all_kind (int tap_fd, uint8_t proto, bool is_v6)
{
  gro_fls_slots (tap_fd, g_active[is_v6][proto == GRO_PROTO_UDP]);
}

void
gro_fls_all (int tap_fd)
{
  gro_fls_slots (tap_fd, gro_active_slots ());
}

static bool
gro_seg_room (const GroEnt *gro, size_t add_len)
{
  size_t hdr = (size_t)gro->mac_hl + gro->ip_hl + gro->l4_hl;
  size_t pl = gro->len - hdr + add_len;
  return (pl + gro->gso_sz - 1) / gro->gso_sz <= GRO_SEG_MAX;
}

static bool
gro_tcp_try (int tap_fd, const uint8_t *frm, size_t len, size_t mac_hl,
             bool is_v6, bool zc)
{
  size_t ip_hl = is_v6 ? 40U : (size_t)((frm[mac_hl] & 0x0fU) * 4U);
  if (ip_hl < (is_v6 ? 40U : 20U) || len < mac_hl + ip_hl + 20U)
    return false;
  const uint8_t *ip = frm + mac_hl;
  const uint8_t *tcp = ip + ip_hl;
  size_t tcp_hl = (size_t)(((tcp[12] >> 4) & 0x0fU) * 4U);
  if (tcp_hl < 20U || len < mac_hl + ip_hl + tcp_hl + 1U)
    return false;
  size_t pl_len = len - mac_hl - ip_hl - tcp_hl;
  uint32_t seq = u32_be_rd (tcp + 4);
  uint16_t sp = u16_be_rd (tcp + 0);
  uint16_t dp = u16_be_rd (tcp + 2);
  int slot = (int)((sp ^ dp ^ ip[15]) % GRO_SLOTS);
  GroEnt *gro = &g_gro[slot];

  if (gro_active_slots () & (1U << slot))
    {
      uint8_t *gro_ip = (gro->zc ? gro->hdr : gro->buf) + gro->mac_hl;
      uint8_t *gro_tcp = gro_ip + gro->ip_hl;
      if (gro->proto == GRO_PROTO_TCP && gro->is_v6 == is_v6
          && gro->sport == sp && gro->dport == dp
          && gro->ip_hl == ip_hl && gro->l4_hl == tcp_hl
          && memcmp (gro->src_ip, is_v6 ? ip + 8 : ip + 12, is_v6 ? 16 : 4) == 0
          && memcmp (gro->dst_ip, is_v6 ? ip + 24 : ip + 16, is_v6 ? 16 : 4) == 0
          && memcmp (gro_tcp, tcp, 4) == 0
          && memcmp (gro_tcp + 8, tcp + 8, 8) == 0
          && seq == gro->nxt_seq && (gro->len + pl_len) <= GRO_MAX_SZ
          && gro_seg_room (gro, pl_len) && gro->zc == zc
          && (!zc || gro->seg_cnt < GRO_SEG_MAX))
        {
          if (zc)
            {
              gro->iov[gro->seg_cnt].iov_base = (void *)(tcp + tcp_hl);
              gro->iov[gro->seg_cnt].iov_len = pl_len;
              gro->seg_cnt++;
            }
          else
            memcpy (gro->buf + gro->len, tcp + tcp_hl, pl_len);
          gro->len += pl_len;
          gro->nxt_seq += (uint32_t)pl_len;
          memcpy ((uint8_t *)gro_tcp + 8, tcp + 8, 8);
          gro_tcp[13] |= tcp[13];
          if ((tcp[13] & 0x09U) != 0)
            gro_ent_fls (tap_fd, slot);
          return true;
        }
      gro_ent_fls (tap_fd, slot);
    }

  gro->zc = zc;
  gro->seg_cnt = 0;
  if (zc)
    {
      memcpy (gro->hdr, frm, mac_hl + ip_hl + tcp_hl);
      gro->iov[0].iov_base = (void *)(tcp + tcp_hl);
      gro->iov[0].iov_len = pl_len;
      gro->seg_cnt = 1;
    }
  else
    memcpy (gro->buf, frm, len);
  gro->len = len;
  memset (gro->src_ip, 0, sizeof (gro->src_ip));
  memset (gro->dst_ip, 0, sizeof (gro->dst_ip));
  memcpy (gro->src_ip, is_v6 ? ip + 8 : ip + 12, is_v6 ? 16 : 4);
  memcpy (gro->dst_ip, is_v6 ? ip + 24 : ip + 16, is_v6 ? 16 : 4);
  gro->sport = sp;
  gro->dport = dp;
  gro->nxt_seq = seq + (uint32_t)pl_len;
  gro->gso_sz = (uint16_t)pl_len;
  gro->mac_hl = (uint8_t)mac_hl;
  gro->ip_hl = (uint8_t)ip_hl;
  gro->l4_hl = (uint8_t)tcp_hl;
  gro->proto = GRO_PROTO_TCP;
  gro->is_v6 = is_v6;
  g_active[is_v6][0] |= 1U << slot;
  if ((tcp[13] & 0x09U) != 0)
    gro_ent_fls (tap_fd, slot);
  return true;
}

static bool
gro_udp_try (int tap_fd, const uint8_t *frm, size_t len, size_t mac_hl,
             bool is_v6, bool zc)
{
  if (!tap_caps ()->udp_gso)
    return false;
  size_t ip_hl = is_v6 ? 40U : (size_t)((frm[mac_hl] & 0x0fU) * 4U);
  if (ip_hl < (is_v6 ? 40U : 20U) || len < mac_hl + ip_hl + 8U)
    return false;
  const uint8_t *ip = frm + mac_hl;
  const uint8_t *udp = ip + ip_hl;
  size_t pl_len = len - mac_hl - ip_hl - 8U;
  if (pl_len == 0)
    return false;
  uint16_t sp = u16_be_rd (udp + 0);
  uint16_t dp = u16_be_rd (udp + 2);
  int slot = (int)((sp ^ dp ^ ip[15] ^ 0x5aU) % GRO_SLOTS);
  GroEnt *gro = &g_gro[slot];

  if (gro_active_slots () & (1U << slot))
    {
      const uint8_t *gro_ip = (gro->zc ? gro->hdr : gro->buf) + gro->mac_hl;
      const uint8_t *gro_udp = gro_ip + gro->ip_hl;
      if (gro->proto == GRO_PROTO_UDP && gro->is_v6 == is_v6
          && gro->sport == sp && gro->dport == dp
          && gro->ip_hl == ip_hl
          && memcmp (gro->src_ip, is_v6 ? ip + 8 : ip + 12, is_v6 ? 16 : 4) == 0
          && memcmp (gro->dst_ip, is_v6 ? ip + 24 : ip + 16, is_v6 ? 16 : 4) == 0
          && memcmp (gro_udp, udp, 4) == 0 && gro->gso_sz == pl_len
          && (gro->len + pl_len) <= GRO_MAX_SZ
          && gro_seg_room (gro, pl_len) && gro->zc == zc
          && (!zc || gro->seg_cnt < GRO_SEG_MAX))
        {
          if (zc)
            {
              gro->iov[gro->seg_cnt].iov_base = (void *)(udp + 8);
              gro->iov[gro->seg_cnt].iov_len = pl_len;
              gro->seg_cnt++;
            }
          else
            memcpy (gro->buf + gro->len, udp + 8, pl_len);
          gro->len += pl_len;
          return true;
        }
      gro_ent_fls (tap_fd, slot);
    }

  gro->zc = zc;
  gro->seg_cnt = 0;
  if (zc)
    {
      memcpy (gro->hdr, frm, mac_hl + ip_hl + 8U);
      gro->iov[0].iov_base = (void *)(udp + 8);
      gro->iov[0].iov_len = pl_len;
      gro->seg_cnt = 1;
    }
  else
    memcpy (gro->buf, frm, len);
  gro->len = len;
  memset (gro->src_ip, 0, sizeof (gro->src_ip));
  memset (gro->dst_ip, 0, sizeof (gro->dst_ip));
  memcpy (gro->src_ip, is_v6 ? ip + 8 : ip + 12, is_v6 ? 16 : 4);
  memcpy (gro->dst_ip, is_v6 ? ip + 24 : ip + 16, is_v6 ? 16 : 4);
  gro->sport = sp;
  gro->dport = dp;
  gro->nxt_seq = 0;
  gro->gso_sz = (uint16_t)pl_len;
  gro->mac_hl = (uint8_t)mac_hl;
  gro->ip_hl = (uint8_t)ip_hl;
  gro->l4_hl = 8;
  gro->proto = GRO_PROTO_UDP;
  gro->is_v6 = is_v6;
  g_active[is_v6][1] |= 1U << slot;
  return true;
}


#include <ifaddrs.h>
#include <net/if.h>
static bool
gro_dst_local4 (const uint8_t dst[4])
{
  static uint32_t addrs[64];
  static int cnt = -1;
  if (cnt < 0)
    {
      cnt = 0;
      struct ifaddrs *ifa = NULL;
      if (getifaddrs (&ifa) == 0)
        {
          for (struct ifaddrs *q = ifa; q && cnt < 64; q = q->ifa_next)
            if (q->ifa_addr && q->ifa_addr->sa_family == AF_INET)
              memcpy (&addrs[cnt++],
                      &((struct sockaddr_in *)q->ifa_addr)->sin_addr, 4);
          freeifaddrs (ifa);
        }
    }
  uint32_t d;
  memcpy (&d, dst, 4);
  for (int i = 0; i < cnt; i++)
    if (addrs[i] == d)
      return true;
  return false;
}

static bool
gro_dst_local6 (const uint8_t dst[16])
{
  static uint8_t addrs[64][16];
  static int cnt = -1;
  if (cnt < 0)
    {
      cnt = 0;
      struct ifaddrs *ifa = NULL;
      if (getifaddrs (&ifa) == 0)
        {
          for (struct ifaddrs *q = ifa; q && cnt < 64; q = q->ifa_next)
            if (q->ifa_addr && q->ifa_addr->sa_family == AF_INET6)
              memcpy (addrs[cnt++],
                      &((struct sockaddr_in6 *)q->ifa_addr)->sin6_addr, 16);
          freeifaddrs (ifa);
        }
    }
  for (int i = 0; i < cnt; i++)
    if (memcmp (addrs[i], dst, 16) == 0)
      return true;
  return false;
}

void
gro_fed (int tap_fd, const uint8_t *vnet_frm, size_t vnet_len, bool zc)
{
  if (!vnet_frm || vnet_len <= VNET_HL + ETH_HLEN)
    return;
  const uint8_t *frm = vnet_frm + VNET_HL;
  size_t len = vnet_len - VNET_HL;
  size_t mac_hl = ETH_HLEN;
  if (len < mac_hl + 20U)
    goto bypass;
  uint16_t eth_type = u16_be_rd (frm + 12);
  if ((eth_type == 0x8100U || eth_type == 0x88A8U) && len >= ETH_HLEN + 4U + 20U)
    {
      mac_hl = ETH_HLEN + 4U;
      eth_type = u16_be_rd (frm + 16);
    }

  if (eth_type == 0x86DDU)
    {
      const uint8_t *ip6 = frm + mac_hl;
      if (len < mac_hl + 40U)
        goto bypass;
      if (!gro_dst_local6 (ip6 + 24))
        goto bypass;
      if (ip6[6] == GRO_PROTO_TCP)
        {
          gro_fls_all_kind (tap_fd, GRO_PROTO_UDP, true);
          if (gro_tcp_try (tap_fd, frm, len, mac_hl, true, zc))
            return;
        }
      else if (ip6[6] == GRO_PROTO_UDP)
        {
          gro_fls_all_kind (tap_fd, GRO_PROTO_TCP, true);
          if (gro_udp_try (tap_fd, frm, len, mac_hl, true, zc))
            return;
        }
      goto bypass;
    }

  if (eth_type == 0x0800U)
    {
      const uint8_t *ip4 = frm + mac_hl;
      if (len < mac_hl + 20U)
        goto bypass;
      uint8_t ihl = (uint8_t)((ip4[0] & 0x0fU) * 4U);
      if (ihl < 20U || len < mac_hl + ihl + 8U)
        goto bypass;
      if (!gro_dst_local4 (ip4 + 16))
        goto bypass;
      if (ip4[9] == GRO_PROTO_TCP)
        {
          gro_fls_all_kind (tap_fd, GRO_PROTO_UDP, false);
          if (gro_tcp_try (tap_fd, frm, len, mac_hl, false, zc))
            return;
        }
      else if (ip4[9] == GRO_PROTO_UDP)
        {
          gro_fls_all_kind (tap_fd, GRO_PROTO_TCP, false);
          if (gro_udp_try (tap_fd, frm, len, mac_hl, false, zc))
            return;
        }
      goto bypass;
    }

bypass:
  gro_fls_all (tap_fd);
  struct iovec iov = { .iov_base = (void *)vnet_frm, .iov_len = vnet_len };
  if (!tap_writev_all (tap_fd, &iov, 1))
    {
      static uint64_t last_log_ts;
      uint64_t now = sys_ts ();
      if (now - last_log_ts > 5000ULL)
        {
          perror ("gro: bypass write");
          last_log_ts = now;
        }
    }
}
