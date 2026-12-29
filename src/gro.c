#include "gro.h"
#include "tap.h"
#include "udp.h"
#include "utils.h"
#include <linux/virtio_net.h>
#include <netinet/tcp.h>
#include <stdatomic.h>
#include <string.h>

_Static_assert (sizeof (struct virtio_net_hdr) == VNET_HL, "vnet header size");

static _Atomic uint64_t g_gro_drop_cnt;

uint64_t
gro_drop_get (void)
{
  return atomic_load_explicit (&g_gro_drop_cnt, memory_order_relaxed);
}

static uint16_t
rd16 (const uint8_t *ptr)
{
  return (uint16_t)((ptr[0] << 8) | ptr[1]);
}

static void
wr16 (uint8_t *ptr, uint16_t value)
{
  ptr[0] = value >> 8;
  ptr[1] = (uint8_t)value;
}

static uint32_t
sum_add (uint32_t sum, const uint8_t *buf, size_t len)
{
  while (len >= 2)
    {
      sum += rd16 (buf);
      buf += 2;
      len -= 2;
    }
  return len ? sum + ((uint32_t)buf[0] << 8) : sum;
}

static uint16_t
fold (uint32_t sum)
{
  sum = (sum & UINT16_MAX) + (sum >> 16);
  return (uint16_t)(sum + (sum >> 16));
}

static bool
seg_parse (const uint8_t *vnet, size_t len, VnetSeg *seg, bool gso)
{
  if (len < VNET_HL + ETH_HLEN || len > FRAG_DATA_MAX)
    return false;
  struct virtio_net_hdr vh;
  memcpy (&vh, vnet, sizeof (vh));
  if (gso ? (!vh.gso_size || vh.flags != VIRTIO_NET_HDR_F_NEEDS_CSUM)
          : (vh.gso_type || vh.gso_size || vh.flags > VIRTIO_NET_HDR_F_DATA_VALID))
    return false;

  const uint8_t *frm = vnet + VNET_HL;
  size_t size = len - VNET_HL;
  size_t mac = ETH_HLEN;
  uint16_t type = rd16 (frm + mac - 2);
  if (type == 0x8100 || type == 0x88a8)
    {
      mac += 4;
      if (size < mac)
        return false;
      type = rd16 (frm + mac - 2);
    }
  const uint8_t *ip = frm + mac;
  bool v6 = type == 0x86dd;
  size_t off = mac + (v6 ? 40 : 20);
  if (size < off + 8)
    return false;
  if (v6)
    {
      if (ip[0] >> 4 != 6 || rd16 (ip + 4) != size - off)
        return false;
    }
  else if (type != 0x0800 || ip[0] != 0x45 || rd16 (ip + 2) != size - mac
           || (rd16 (ip + 6) & ~0x4000U)
           || fold (sum_add (0, ip, 20)) != UINT16_MAX)
    return false;

  uint8_t proto = ip[v6 ? 6 : 9];
  const uint8_t *l4 = frm + off;
  size_t l4_len = size - off;
  bool tcp = proto == IPPROTO_TCP;
  size_t head = off + 8;
  uint32_t seq = 0;
  if (tcp)
    {
      static const uint8_t ts_opt[] = { TCPOPT_NOP, TCPOPT_NOP,
                                        TCPOPT_TIMESTAMP, TCPOLEN_TIMESTAMP };
      if (l4_len < 20)
        return false;
      size_t thl = (l4[12] >> 4) * 4U;
      if (thl < 20 || thl > l4_len)
        return false;
      if (gso)
        {
          uint8_t expected = v6 ? VIRTIO_NET_HDR_GSO_TCPV6 : VIRTIO_NET_HDR_GSO_TCPV4;
          if ((vh.gso_type & ~VIRTIO_NET_HDR_GSO_ECN) != expected
              || (l4[13] & (TH_SYN | TH_RST | TH_URG)))
            return false;
        }
      else if ((l4[13] & ~TH_PUSH) != TH_ACK || (l4[12] & 15)
               || (thl != 20 && (thl != 20 + 2 + TCPOLEN_TIMESTAMP
                                 || memcmp (l4 + 20, ts_opt, sizeof (ts_opt)))))
        return false;
      head = off + thl;
      seq = ((uint32_t)rd16 (l4 + 4) << 16) | rd16 (l4 + 6);
    }
  else if (proto != IPPROTO_UDP || rd16 (l4 + 4) != l4_len
           || (gso && vh.gso_type != VIRTIO_NET_HDR_GSO_UDP_L4))
    return false;
  if (head >= size || vh.hdr_len > size || ((gso || vh.hdr_len) && vh.hdr_len < head))
    return false;
  uint32_t base = v6 ? sum_add (proto, ip + 8, 32) : sum_add (proto, ip + 12, 8);
  uint16_t csum_off = tcp ? 16 : 6;
  if (vh.flags == VIRTIO_NET_HDR_F_NEEDS_CSUM)
    {
      if (vh.csum_start != off || vh.csum_offset != csum_off
          || rd16 (l4 + csum_off) != fold (base + l4_len))
        return false;
    }
  else if ((!tcp && !rd16 (l4 + 6))
           || fold (sum_add (base + l4_len, l4, l4_len)) != UINT16_MAX)
    return false;
  *seg = (VnetSeg){ .frm = frm, .mac_hl = mac, .l4_off = off, .pl_off = head,
                    .pl_len = size - head, .seg_pl = gso ? vh.gso_size : size - head,
                    .seq0 = seq, .sum_base = base, .is_v6 = v6, .tcp = tcp };
  return true;
}

bool
vnet_seg_parse (const uint8_t *vnet, size_t len, VnetSeg *seg)
{
  return seg_parse (vnet, len, seg, true);
}

static void
seg_header (const VnetSeg *seg, uint8_t *dst, size_t bytes, bool gso)
{
  uint8_t *frm = dst + VNET_HL;
  uint8_t *ip = frm + seg->mac_hl;
  uint8_t *l4 = frm + seg->l4_off;
  size_t l4_len = seg->pl_off - seg->l4_off + bytes;
  if (seg->is_v6)
    wr16 (ip + 4, l4_len);
  else
    {
      wr16 (ip + 2, 20 + l4_len);
      wr16 (ip + 4, rd16 (ip + 4) + seg->pl_pos / seg->seg_pl);
      wr16 (ip + 10, 0);
      wr16 (ip + 10, ~fold (sum_add (0, ip, 20)));
    }
  if (!seg->tcp)
    wr16 (l4 + 4, l4_len);
  uint16_t offset = seg->tcp ? 16 : 6;
  wr16 (l4 + offset, fold (seg->sum_base + l4_len));
  struct virtio_net_hdr vh = { .flags = VIRTIO_NET_HDR_F_NEEDS_CSUM,
                               .csum_start = seg->l4_off, .csum_offset = offset };
  if (gso)
    {
      vh.gso_type = !seg->tcp ? VIRTIO_NET_HDR_GSO_UDP_L4
                    : seg->is_v6 ? VIRTIO_NET_HDR_GSO_TCPV6 : VIRTIO_NET_HDR_GSO_TCPV4;
      vh.hdr_len = seg->pl_off;
      vh.gso_size = seg->seg_pl;
    }
  memcpy (dst, &vh, sizeof (vh));
}

bool
vnet_seg_next (VnetSeg *seg, uint8_t *dst, size_t *head_len, uint8_t **payload,
               size_t *pl_len)
{
  if (seg->pl_pos >= seg->pl_len)
    return false;
  size_t left = seg->pl_len - seg->pl_pos;
  size_t bytes = left < seg->seg_pl ? left : seg->seg_pl;
  memcpy (dst + VNET_HL, seg->frm, seg->pl_off);
  if (seg->tcp)
    {
      uint8_t *tcp = dst + VNET_HL + seg->l4_off;
      uint32_t seq = seg->seq0 + seg->pl_pos;
      wr16 (tcp + 4, seq >> 16);
      wr16 (tcp + 6, seq);
      if (bytes < left)
        tcp[13] &= ~(TH_FIN | TH_PUSH);
      if (seg->pl_pos)
        tcp[13] &= ~0x80;
    }
  seg_header (seg, dst, bytes, false);
  *head_len = VNET_HL + seg->pl_off;
  *payload = (uint8_t *)seg->frm + seg->pl_off + seg->pl_pos;
  *pl_len = bytes;
  seg->pl_pos += bytes;
  return true;
}

typedef struct
{
  VnetSeg first;
  size_t count;
  size_t bytes;
  bool zc;
  uint8_t buf[FRAG_DATA_MAX];
  struct iovec iov[1 + BATCH_MAX];
} Gro;

static Gro gro;

static bool
can_append (const VnetSeg *next)
{
  const VnetSeg *first = &gro.first;
  if (first->mac_hl != next->mac_hl || first->is_v6 != next->is_v6
      || first->tcp != next->tcp || first->pl_off != next->pl_off
      || next->pl_len > first->seg_pl || gro.count >= BATCH_MAX
      || VNET_HL + first->pl_off + gro.bytes + next->pl_len > FRAG_DATA_MAX
      || memcmp (first->frm, next->frm, first->mac_hl))
    return false;
  const uint8_t *prev = first->frm + first->mac_hl;
  const uint8_t *curr = next->frm + next->mac_hl;
  if (first->is_v6)
    {
      if (memcmp (prev, curr, 4) || memcmp (prev + 6, curr + 6, 34))
        return false;
    }
  else if (prev[1] != curr[1] || memcmp (prev + 6, curr + 6, 4)
           || memcmp (prev + 12, curr + 12, 8)
           || (uint16_t)(rd16 (prev + 4) + gro.count) != rd16 (curr + 4))
    return false;
  prev = first->frm + first->l4_off;
  curr = next->frm + next->l4_off;
  if (memcmp (prev, curr, 4))
    return false;
  if (!first->tcp)
    return next->pl_len == first->seg_pl;
  return first->seq0 + (uint32_t)gro.bytes == next->seq0
         && !memcmp (prev + 8, curr + 8, 5) && rd16 (prev + 14) == rd16 (curr + 14)
         && !memcmp (prev + 18, curr + 18, first->pl_off - first->l4_off - 18);
}

static void
deliver (int fd, struct iovec *iov, int count)
{
  if (!tap_writev_all (fd, iov, count))
    atomic_fetch_add_explicit (&g_gro_drop_cnt, 1, memory_order_relaxed);
}

void
gro_fls_all (int fd)
{
  if (!gro.count)
    return;
  const VnetSeg *first = &gro.first;
  size_t head = VNET_HL + first->pl_off;
  if (gro.count == 1)
    gro.iov[0] = (struct iovec){ (void *)(first->frm - VNET_HL), head + gro.bytes };
  else
    {
      seg_header (first, gro.buf, gro.bytes, true);
      gro.iov[0] = (struct iovec){ gro.buf, gro.zc ? head : head + gro.bytes };
    }
  deliver (fd, gro.iov, gro.zc && gro.count > 1 ? 1 + gro.count : 1);
  gro.count = 0;
}

void
gro_fed (int fd, const uint8_t *vnet, size_t len, bool zc)
{
  VnetSeg seg;
  if (!seg_parse (vnet, len, &seg, false)
      || !(seg.tcp ? tap_caps ()->tcp_gso : tap_caps ()->udp_gso))
    {
      gro_fls_all (fd);
      struct iovec iov = { (void *)vnet, len };
      deliver (fd, &iov, 1);
      return;
    }
  if (gro.count && (gro.zc != zc || !can_append (&seg)))
    gro_fls_all (fd);
  size_t head = VNET_HL + seg.pl_off;
  if (!gro.count)
    {
      gro.first = seg;
      gro.zc = zc;
      gro.bytes = 0;
      if (!zc)
        {
          memcpy (gro.buf, vnet, head);
          gro.first.frm = gro.buf + VNET_HL;
        }
    }
  else if (zc && gro.count == 1)
    memcpy (gro.buf, gro.first.frm - VNET_HL, head);
  gro.count++;
  if (zc)
    gro.iov[gro.count] = (struct iovec){ (void *)(vnet + head), seg.pl_len };
  else
    memcpy (gro.buf + head + gro.bytes, vnet + head, seg.pl_len);
  gro.bytes += seg.pl_len;
  bool push = seg.tcp && (seg.frm[seg.l4_off + 13] & TH_PUSH);
  if (push && gro.count > 1)
    gro.buf[VNET_HL + seg.l4_off + 13] |= TH_PUSH;
  if (push || seg.pl_len < gro.first.seg_pl || gro.count == BATCH_MAX)
    gro_fls_all (fd);
}
