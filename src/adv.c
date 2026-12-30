#include "adv.h"
#include "adm.h"
#include "monocypher.h"
#include "pkt.h"
#include "tcp.h"
#include "utils.h"
#include <stdlib.h>
#include <string.h>

#define LSA_REFRESH (RT_GHS_TS / 2)
#define LSA_LEASE (2 * LSA_REFRESH)
#define LSA_MAX (1024U * 1024U)
#define LSA_HEADER 19U
#define LSA_LINK 17U
#define LSA_HINT 24U
#define LSA_FRAGMENT 12U
#define LSA_DELTA_FLAG (1U << 31)
#define LSA_BASE_TAG 16U
#define LSA_DELTA_HEADER (22U + LSA_BASE_TAG)
#define LSA_DELTA_ENTRY (2U + LSA_LINK - 6U)

_Static_assert ((LSA_MAX - LSA_HEADER) / LSA_LINK <= UINT16_MAX,
                "delta indices must cover every LSA edge");

typedef struct Known
{
  uint8_t mac[6];
  uint64_t seq;
  UT_hash_handle hh;
} Known;

struct AdvSes
{
  uint8_t mac[6];
  Known *known;
  uint64_t synced;
  bool active;
  bool reflected;
  uint8_t origin[6];
  uint64_t seq;
  uint32_t id, offset, sent, total;
  unsigned retries;
  uint64_t timeout;
  bool tx_delta;
  uint8_t *rx;
  uint32_t rx_id, rx_len, rx_total;
  UT_hash_handle hh;
};

static uint64_t
read_be (const uint8_t *data, unsigned len)
{
  uint64_t value = 0;
  for (unsigned idx = 0; idx < len; idx++)
    value = (value << 8) | data[idx];
  return value;
}

static void
write_be (uint8_t *data, unsigned len, uint64_t value)
{
  while (len)
    {
      data[--len] = (uint8_t)value;
      value >>= 8;
    }
}

void
adv_init (Adv *adv)
{
  memset (adv, 0, sizeof (*adv));
  adv->packet = u32_rnd ();
  adv->sequence = wall_ts ();
  adv->publish = true;
}

static AdvSes *
session_get (Adv *adv, const uint8_t mac[6])
{
  AdvSes *peer;
  HASH_FIND (hh, adv->sessions, mac, 6, peer);
  if (!peer)
    {
      peer = calloc (1, sizeof (*peer));
      if (!peer)
        return NULL;
      memcpy (peer->mac, mac, 6);
      HASH_ADD (hh, adv->sessions, mac, 6, peer);
    }
  return peer;
}

void
adv_ses_drop (Adv *adv, const uint8_t mac[6])
{
  AdvSes *peer;
  HASH_FIND (hh, adv->sessions, mac, 6, peer);
  if (!peer)
    return;
  HASH_DEL (adv->sessions, peer);
  while (peer->known)
    {
      Known *item = peer->known;
      HASH_DEL (peer->known, item);
      free (item);
    }
  free (peer->rx);
  free (peer);
}

static void
lsa_clear (Lsa *lsa)
{
  free (lsa->wire);
  free (lsa->links);
  free (lsa->delta);
  lsa->delta = NULL;
  lsa->delta_len = 0;
  lsa->delta_base = 0;
  lsa->wire = NULL;
  lsa->links = NULL;
  lsa->len = lsa->count = 0;
}

void
adv_free (Adv *adv)
{
  while (adv->sessions)
    adv_ses_drop (adv, adv->sessions->mac);
  while (adv->db)
    {
      Lsa *lsa = adv->db;
      HASH_DEL (adv->db, lsa);
      lsa_clear (lsa);
      free (lsa);
    }
}

static void
remember (AdvSes *peer, const uint8_t mac[6], uint64_t seq)
{
  Known *item;
  HASH_FIND (hh, peer->known, mac, 6, item);
  if (!item)
    {
      item = calloc (1, sizeof (*item));
      if (!item)
        return;
      memcpy (item->mac, mac, 6);
      HASH_ADD (hh, peer->known, mac, 6, item);
    }
  if (seq > item->seq)
    item->seq = seq;
}

static void
link_metrics (Link *link, const uint8_t *edge)
{
  link->delay = (int64_t)read_be (edge + 6, 8);
  link->loss = edge[14];
  link->mtu = read_be (edge + 15, 2);
}

static bool
same_structure (const Lsa *old, const uint8_t *wire, uint32_t len, uint32_t count)
{
  uint32_t hints = LSA_HEADER + count * LSA_LINK;
  if (!old || !old->wire || old->len != len || old->count != count
      || old->wire[14] != wire[14]
      || memcmp (old->wire + hints, wire + hints, len - hints))
    return false;
  for (uint32_t idx = 0; idx < count; idx++)
    {
      uint32_t off = LSA_HEADER + idx * LSA_LINK;
      if (memcmp (old->wire + off, wire + off, 6))
        return false;
    }
  return true;
}

static uint8_t *
make_delta (const Lsa *old, const uint8_t *wire, uint32_t len,
            uint32_t count, uint32_t *delta_len)
{
  if (!same_structure (old, wire, len, count))
    return NULL;
  uint32_t size = LSA_DELTA_HEADER;
  for (uint32_t idx = 0; idx < count; idx++)
    {
      uint32_t off = LSA_HEADER + idx * LSA_LINK + 6;
      if (memcmp (old->wire + off, wire + off, LSA_LINK - 6))
        size += LSA_DELTA_ENTRY;
    }
  bool refresh = size == LSA_DELTA_HEADER;
  if (refresh && count)
    size += LSA_DELTA_ENTRY;
  if ((refresh && !count) || size >= len)
    return NULL;
  uint8_t *delta = malloc (size);
  if (!delta)
    return NULL;
  memcpy (delta, wire, 14);
  write_be (delta + 14, 8, old->seq);
  crypto_blake2b (delta + 22, LSA_BASE_TAG, old->wire, old->len);
  uint32_t pos = LSA_DELTA_HEADER;
  for (uint32_t idx = 0; idx < count; idx++)
    {
      uint32_t off = LSA_HEADER + idx * LSA_LINK + 6;
      if (!(refresh && idx == 0)
          && !memcmp (old->wire + off, wire + off, LSA_LINK - 6))
        continue;
      write_be (delta + pos, 2, idx);
      memcpy (delta + pos + 2, wire + off, LSA_LINK - 6);
      pos += LSA_DELTA_ENTRY;
    }
  *delta_len = size;
  return delta;
}

static bool
install (Adv *adv, uint8_t *wire, uint32_t len, uint64_t now)
{
  uint32_t count = read_be (wire + 15, 4);
  if (!MAC_IS_VAL (wire) || wire[14] > 1 || count > (len - LSA_HEADER) / LSA_LINK)
    return false;
  uint32_t base = LSA_HEADER + count * LSA_LINK;
  if ((len - base) % LSA_HINT || (!wire[14] && len != base))
    return false;
  Link *links = count ? calloc (count, sizeof (*links)) : NULL;
  if (count && !links)
    return false;
  for (uint32_t idx = 0; idx < count; idx++)
    {
      const uint8_t *edge = wire + LSA_HEADER + idx * LSA_LINK;
      Link *link = &links[idx];
      memcpy (link->mac, edge, 6);
      link_metrics (link, edge);
      if (!MAC_IS_VAL (edge) || !memcmp (wire, edge, 6) || link->loss > 100
          || link->mtu < RT_MTU_MIN || link->delay == RT_F_INF
          || (idx && memcmp (links[idx - 1].mac, edge, 6) >= 0))
        {
          free (links);
          return false;
        }
    }
  Lsa *lsa;
  HASH_FIND (hh, adv->db, wire, 6, lsa);
  if (!lsa)
    {
      lsa = calloc (1, sizeof (*lsa));
      if (!lsa)
        {
          free (links);
          return false;
        }
      memcpy (lsa->mac, wire, 6);
      HASH_ADD (hh, adv->db, mac, 6, lsa);
    }
  if (!lsa->wire || count != lsa->count
      || memcmp (wire + LSA_HEADER, lsa->wire + LSA_HEADER, count * LSA_LINK))
    adv->recalc = true;
  uint32_t delta_len = 0;
  uint8_t *delta = make_delta (lsa, wire, len, count, &delta_len);
  uint64_t delta_base = lsa->seq;
  lsa_clear (lsa);
  lsa->seq = read_be (wire + 6, 8);
  lsa->received = now;
  lsa->wire = wire;
  lsa->len = len;
  lsa->count = count;
  lsa->links = links;
  lsa->delta = delta;
  lsa->delta_len = delta_len;
  lsa->delta_base = delta ? delta_base : 0;
  adv->revision++;
  return true;
}

static int
mac_cmp (const void *left, const void *right)
{
  return memcmp (left, right, 6);
}

static int
hint_cmp (const void *left, const void *right)
{
  return memcmp (left, right, LSA_HINT);
}

static bool
adjacent (Rt *rt, const Cfg *cfg, const Re *peer)
{
  return !peer->r2d && peer->state == RT_ACT && peer->rt_m != RT_F_INF
         && peer->ep_port && (cfg->p2p || peer->is_static)
         && memcmp (peer->mac, cfg->mac, 6) && rt_dir_is_sel (rt, peer);
}

static bool
publish (Adv *adv, Rt *rt, const Cfg *cfg, const Lsa *old, uint64_t now,
         bool *structure_changed)
{
  uint32_t count = 0;
  for (uint32_t idx = 0; idx < rt->cnt; idx++)
    if (adjacent (rt, cfg, &rt->re_arr[idx]))
      count++;
  if (count > (LSA_MAX - LSA_HEADER) / LSA_LINK)
    return false;
  uint32_t base = LSA_HEADER + count * LSA_LINK;
  uint32_t capacity = (LSA_MAX - base) / LSA_HINT;
  if (capacity > rt->cnt)
    capacity = rt->cnt;
  uint8_t *wire = malloc (base + (cfg->p2p ? capacity * LSA_HINT : 0));
  if (!wire)
    return false;
  memcpy (wire, cfg->mac, 6);
  wire[14] = cfg->p2p;
  write_be (wire + 15, 4, count);
  uint32_t len = base;
  uint8_t *edge = wire + LSA_HEADER;
  for (uint32_t idx = 0; idx < rt->cnt; idx++)
    {
      Re *peer = &rt->re_arr[idx];
      if (adjacent (rt, cfg, peer))
        {
          memcpy (edge, peer->mac, 6);
          write_be (edge + 6, 8, peer->rt_m);
          edge[14] = peer->loss_ok ? peer->loss_pct : 0;
          write_be (edge + 15, 2, rt_dir_mtu_adv (rt, peer));
          edge += LSA_LINK;
        }
      if (peer->r2d || !peer->ep_port
          || (memcmp (peer->mac, cfg->mac, 6) && !adjacent (rt, cfg, peer)))
        continue;
      if (cfg->p2p && capacity && tp_mask_has (peer->tp_mask, TP_PROTO_UDP)
          && !rt_src_no_dir (rt, peer->mac) && is_underlay_ip (peer->ep_ip))
        {
          memcpy (wire + len, peer->mac, 6);
          memcpy (wire + len + 6, peer->ep_ip, 16);
          write_be (wire + len + 22, 2, peer->ep_port);
          len += LSA_HINT;
          capacity--;
        }
    }
  qsort (wire + LSA_HEADER, count, LSA_LINK, mac_cmp);
  qsort (wire + base, (len - base) / LSA_HINT, LSA_HINT, hint_cmp);
  if (old && !adv->publish && old->len == len
      && !memcmp (wire + 14, old->wire + 14, len - 14))
    {
      free (wire);
      return true;
    }
  if (old && !adv->publish && same_structure (old, wire, len, count))
    {
      bool minor = true;
      for (uint32_t idx = 0; idx < count; idx++)
        {
          const uint8_t *before = old->wire + LSA_HEADER + idx * LSA_LINK;
          const uint8_t *after = wire + LSA_HEADER + idx * LSA_LINK;
          int64_t diff = (int64_t)read_be (after + 6, 8)
                         - (int64_t)read_be (before + 6, 8);
          int64_t base_m = (int64_t)read_be (before + 6, 8);
          if (diff < 0)
            diff = -diff;
          if (base_m < 0)
            base_m = -base_m;
          if (diff * 16 > base_m + 16
              || memcmp (before + 15, after + 15, 2))
            minor = false;
        }
      if (minor)
        {
          free (wire);
          return true;
        }
    }
  *structure_changed = !same_structure (old, wire, len, count);
  write_be (wire + 6, 8, ++adv->sequence);
  if (!install (adv, wire, len, now))
    {
      free (wire);
      return false;
    }
  adv->publish = false;
  return true;
}

static void
import_hints (Rt *rt, const Cfg *cfg, PPool *pool, const uint8_t *wire,
              uint32_t len, uint64_t now)
{
  uint32_t count = read_be (wire + 15, 4);
  rt_src_upd_auth (rt, wire, read_be (wire + 6, 8), !wire[14], true, now);
  if (!wire[14])
    rt_dir_hint_prune (rt, wire);
  uint16_t reverse = 0;
  for (uint32_t idx = 0; idx < count; idx++)
    {
      const uint8_t *edge = wire + LSA_HEADER + idx * LSA_LINK;
      if (!memcmp (edge, cfg->mac, 6))
        reverse = read_be (edge + 15, 2);
    }
  rt_peer_rev_mtu_set (rt, wire, reverse);
  if (!cfg->p2p || !tp_mask_has (cfg->tp_mask, TP_PROTO_UDP))
    return;
  for (uint32_t pos = LSA_HEADER + count * LSA_LINK; pos < len; pos += LSA_HINT)
    {
      const uint8_t *mac = wire + pos;
      const uint8_t *ip = mac + 6;
      uint16_t port = read_be (mac + 22, 2);
      if (!port || !memcmp (mac, cfg->mac, 6)
          || rt_src_no_dir (rt, mac) || !is_underlay_ip (ip) || IS_LLA_VAL (ip))
        continue;
      bool local = false;
      for (uint32_t idx = 0; idx < rt->cnt; idx++)
        {
          Re *peer = &rt->re_arr[idx];
          if (peer->ep_port == port && !memcmp (peer->ep_ip, ip, 16)
              && !memcmp (peer->mac, cfg->mac, 6))
            local = true;
        }
      if (local)
        continue;
      Re hint = { .ep_port = port, .tp_mask = TP_MASK_UDP };
      memcpy (hint.mac, mac, 6);
      memcpy (hint.ep_ip, ip, 16);
      rt_upd (rt, &hint, now);
      pp_add (pool, ip, port, now, false);
    }
}

static bool
receive (Adv *adv, AdvSes *peer, Rt *rt, const Cfg *cfg, PPool *pool,
         uint64_t now)
{
  uint8_t *wire = peer->rx;
  uint64_t seq = read_be (wire + 6, 8);
  if (!MAC_IS_VAL (wire) || !seq || seq >= UINT64_MAX - 1)
    return false;
  Lsa *old;
  HASH_FIND (hh, adv->db, wire, 6, old);
  if (!memcmp (wire, cfg->mac, 6))
    {
      if (seq > adv->sequence
          || (seq == adv->sequence && old
              && (old->len != peer->rx_len || memcmp (old->wire, wire, old->len))))
        {
          adv->sequence = seq;
          adv->publish = true;
        }
    }
  else if (!old || old->seq < seq)
    {
      if (!install (adv, wire, peer->rx_len, now))
        return false;
      peer->rx = NULL;
      import_hints (rt, cfg, pool, wire, peer->rx_len, now);
    }
  remember (peer, wire, seq);
  free (peer->rx);
  peer->rx = NULL;
  return true;
}

static int
receive_delta (Adv *adv, AdvSes *peer, Rt *rt, const Cfg *cfg, PPool *pool,
               const uint8_t *data, uint32_t len, uint64_t now)
{
  if (len < LSA_DELTA_HEADER + LSA_DELTA_ENTRY
      || (len - LSA_DELTA_HEADER) % LSA_DELTA_ENTRY || !MAC_IS_VAL (data))
    return -1;
  uint64_t seq = read_be (data + 6, 8);
  uint64_t base = read_be (data + 14, 8);
  if (!base || seq <= base || seq >= UINT64_MAX - 1)
    return -1;
  Lsa *old;
  HASH_FIND (hh, adv->db, data, 6, old);
  if (old && old->seq >= seq && memcmp (data, cfg->mac, 6))
    {
      remember (peer, data, seq);
      return 0;
    }
  if (!old || !old->wire || old->seq != base)
    return 1;
  uint8_t tag[LSA_BASE_TAG];
  crypto_blake2b (tag, sizeof (tag), old->wire, old->len);
  if (memcmp (tag, data + 22, sizeof (tag)))
    return 1;
  uint32_t next = 0;
  for (uint32_t pos = LSA_DELTA_HEADER; pos < len; pos += LSA_DELTA_ENTRY)
    {
      uint32_t idx = read_be (data + pos, 2);
      if (idx < next || idx >= old->count)
        return -1;
      next = idx + 1;
    }
  uint32_t full_len = old->len;
  uint8_t *wire = malloc (full_len);
  if (!wire)
    return -1;
  memcpy (wire, old->wire, full_len);
  memcpy (wire + 6, data + 6, 8);
  for (uint32_t pos = LSA_DELTA_HEADER; pos < len; pos += LSA_DELTA_ENTRY)
    {
      uint32_t idx = read_be (data + pos, 2);
      memcpy (wire + LSA_HEADER + idx * LSA_LINK + 6, data + pos + 2, LSA_LINK - 6);
    }
  if (!memcmp (data, cfg->mac, 6))
    {
      if (seq > adv->sequence)
        {
          adv->sequence = seq;
          adv->publish = true;
        }
      free (wire);
    }
  else if (install (adv, wire, full_len, now))
    import_hints (rt, cfg, pool, wire, full_len, now);
  else
    {
      free (wire);
      return -1;
    }
  remember (peer, data, seq);
  return 0;
}

int
adv_on_upd (Adv *adv, Rt *rt, const Cfg *cfg, PPool *pool,
            const uint8_t src[6], const uint8_t *data, size_t len,
            uint64_t now, uint64_t *ack)
{
  if (len <= LSA_FRAGMENT || !MAC_IS_VAL (src) || !memcmp (src, cfg->mac, 6))
    return -1;
  uint32_t id = read_be (data, 4);
  uint32_t offset = read_be (data + 4, 4);
  uint32_t frame = read_be (data + 8, 4);
  bool delta = (frame & LSA_DELTA_FLAG) != 0;
  uint32_t total = frame & ~LSA_DELTA_FLAG;
  len -= LSA_FRAGMENT;
  if (!id || total < LSA_HEADER || total > LSA_MAX || offset >= total
      || len > total - offset || (delta && (offset || len != total)))
    return -1;
  AdvSes *peer = session_get (adv, src);
  if (!peer)
    return -1;
  *ack = ((uint64_t)id << 32) | (offset + len);
  if (delta)
    {
      int result = receive_delta (adv, peer, rt, cfg, pool,
                                  data + LSA_FRAGMENT, total, now);
      if (result > 0)
        *ack = (uint64_t)id << 32;
      return result < 0 ? -1 : 0;
    }
  if (peer->rx_id == id && peer->rx_total == total && offset + len <= peer->rx_len)
    return 0;
  if (!offset)
    {
      free (peer->rx);
      peer->rx = malloc (total);
      peer->rx_len = 0;
      peer->rx_id = id;
      peer->rx_total = total;
    }
  if (!peer->rx || peer->rx_id != id || peer->rx_total != total
      || offset != peer->rx_len)
    return -1;
  memcpy (peer->rx + offset, data + LSA_FRAGMENT, len);
  peer->rx_len += len;
  if (peer->rx_len == total && !receive (adv, peer, rt, cfg, pool, now))
    {
      free (peer->rx);
      peer->rx = NULL;
      peer->rx_len = 0;
      return -1;
    }
  return 0;
}

uint8_t *
adv_ack_bld (Cry *cry, uint64_t seq, const uint8_t dst[6], uint8_t *buf,
             size_t *len)
{
  uint8_t payload[8], header[PKT_CH_SZ];
  write_be (payload, 8, seq);
  hdr_bld (PT_LSA_ACK, 0, 1, header);
  return pkt_enc_to (cry, dst, header, payload, sizeof (payload), buf, len);
}

void
adv_on_ack (Adv *adv, const uint8_t src[6], const uint8_t *data,
            size_t len, uint64_t now)
{
  (void)now;
  AdvSes *peer;
  HASH_FIND (hh, adv->sessions, src, 6, peer);
  if (!peer || !peer->sent || len != 8 || read_be (data, 4) != peer->id)
    return;
  uint32_t offset = read_be (data + 4, 4);
  if (!offset && peer->tx_delta)
    peer->timeout = 0;
  if (offset != peer->sent)
    return;
  peer->offset = peer->sent;
  peer->retries = 0;
  peer->sent = 0;
  if (peer->offset == peer->total)
    {
      remember (peer, peer->origin, peer->seq);
      peer->seq = 0;
    }
}

static void
sync_peer (Adv *adv, AdvSes *peer, Lsa *urgent, const Re *direct,
           Udp *udp, Cry *cry, Rt *rt, const Cfg *cfg, uint64_t now)
{
  if (peer->synced == adv->revision)
    return;
  uint32_t overhead = (is_ip_v4m (direct->ep_ip) ? 28 : 48) + PKT_HDR_SZ + LSA_FRAGMENT;
  uint32_t mtu = rt_dir_mtu_get (rt, direct);
  if (mtu <= overhead)
    return;
  uint32_t budget = mtu - overhead;
  if (budget > PKT_PT_MAX - LSA_FRAGMENT)
    budget = PKT_PT_MAX - LSA_FRAGMENT;
  Lsa *previous;
  HASH_FIND (hh, adv->db, peer->origin, 6, previous);
  Known *known;
  HASH_FIND (hh, peer->known, peer->origin, 6, known);
  bool force_full = false;
  Lsa *lsa = NULL;
  if (peer->seq && !urgent && (!known || known->seq < peer->seq))
    {
      lsa = previous;
      if (!lsa || !lsa->wire || lsa->seq != peer->seq)
        lsa = NULL;
      else if (peer->sent && peer->sent - peer->offset > budget)
        peer->seq = 0;
      else if (peer->sent)
        {
          if (now < peer->timeout)
            return;
          if (peer->tx_delta)
            {
              force_full = true;
              peer->seq = 0;
            }
          else if (++peer->retries >= 3)
            lsa = NULL;
        }
    }
  if (!lsa)
    {
      if (urgent)
        lsa = urgent;
      else
        {
          if (!peer->reflected)
            {
              Lsa *own;
              peer->reflected = true;
              HASH_FIND (hh, adv->db, peer->mac, 6, own);
              HASH_FIND (hh, peer->known, peer->mac, 6, known);
              if (own && own->wire && (!known || known->seq < own->seq))
                lsa = own;
            }
          Lsa *start = previous && previous->hh.next ? previous->hh.next : adv->db;
          Lsa *scan = start;
          if (!lsa && scan)
            do
              {
                Known *item;
                HASH_FIND (hh, peer->known, scan->mac, 6, item);
                if (scan->wire && (!item || item->seq < scan->seq))
                  {
                    lsa = scan;
                    break;
                  }
                scan = scan->hh.next ? scan->hh.next : adv->db;
              }
            while (scan != start);
        }
      if (!lsa)
        {
          peer->synced = adv->revision;
          peer->seq = peer->sent = 0;
          return;
        }
      peer->seq = 0;
    }
  if (!peer->seq)
    {
      Known *item;
      HASH_FIND (hh, peer->known, lsa->mac, 6, item);
      peer->tx_delta = !force_full && item && lsa->delta
                       && item->seq == lsa->delta_base && lsa->delta_len <= budget;
      memcpy (peer->origin, lsa->mac, 6);
      peer->seq = lsa->seq;
      peer->offset = 0;
      peer->sent = 0;
      peer->retries = 0;
      peer->total = peer->tx_delta ? lsa->delta_len : lsa->len;
      if (++adv->packet == 0)
        adv->packet++;
      peer->id = adv->packet;
    }
  uint32_t size = peer->total - peer->offset;
  if (size > budget)
    size = budget;
  if (peer->sent && peer->sent - peer->offset < size)
    size = peer->sent - peer->offset;
  static uint8_t payload[PKT_PT_MAX], packet[UDP_PL_MAX];
  uint8_t header[PKT_CH_SZ];
  write_be (payload, 4, peer->id);
  write_be (payload + 4, 4, peer->offset);
  write_be (payload + 8, 4, peer->total | (peer->tx_delta ? LSA_DELTA_FLAG : 0));
  memcpy (payload + LSA_FRAGMENT,
          (peer->tx_delta ? lsa->delta : lsa->wire) + peer->offset, size);
  hdr_bld (PT_LSA, 0, 1, header);
  size_t len = 0;
  pkt_enc_to (cry, direct->mac, header, payload, size + LSA_FRAGMENT, packet, &len);
  peer->sent = peer->offset + size;
  peer->timeout = now + (direct->rto ? direct->rto : RTO_INIT);
  if (len && tp_send_ctrl (udp, rt, cfg, direct->ep_ip, direct->ep_port, packet, len))
    {
      rt->adv_tx_cnt++;
      rt->ctrl_tx_b += len;
      rt_tx_ack (rt, direct->ep_ip, direct->ep_port, now);
    }
}

static void
expire (Adv *adv, const Cfg *cfg, uint64_t now)
{
  Lsa *lsa, *next;
  HASH_ITER (hh, adv->db, lsa, next)
  {
    if (!memcmp (lsa->mac, cfg->mac, 6) || now < lsa->received
        || now - lsa->received < LSA_LEASE)
      continue;
    if (lsa->wire)
      {
        lsa_clear (lsa);
        adv->recalc = true;
        adv->revision++;
      }
    if (now - lsa->received >= 2 * LSA_LEASE)
      {
        for (AdvSes *peer = adv->sessions; peer; peer = peer->hh.next)
          {
            Known *item;
            HASH_FIND (hh, peer->known, lsa->mac, 6, item);
            if (item)
              {
                HASH_DEL (peer->known, item);
                free (item);
              }
          }
        HASH_DEL (adv->db, lsa);
        free (lsa);
      }
  }
}

void
adv_tick (Udp *udp, Cry *cry, Rt *rt, const Cfg *cfg, Adv *adv,
          uint64_t now, Adm *adm)
{
  expire (adv, cfg, now);
  Lsa *local;
  HASH_FIND (hh, adv->db, cfg->mac, 6, local);
  bool structure_changed = false;
  if (!local || (now >= local->received && now - local->received >= LSA_REFRESH))
    adv->publish = true;
  if (adv->publish || rt->adv_dirty || adv->last_rev != rt->sync_rev)
    {
      if (!publish (adv, rt, cfg, local, now, &structure_changed))
        return;
      rt->adv_dirty = false;
    }
  if (structure_changed)
    HASH_FIND (hh, adv->db, cfg->mac, 6, local);
  if (adv->recalc && spf_run (rt, adv->db, &adv->fallback))
    adv->recalc = false;
  adv->last_rev = rt->sync_rev;
  for (uint32_t idx = 0; idx < rt->cnt; idx++)
    {
      Re *direct = &rt->re_arr[idx];
      if (!adjacent (rt, cfg, direct))
        continue;
      if (adm)
        {
          adm_lock (adm);
          AdmEnt *entry = adm_fnd (adm, direct->mac);
          bool ok = entry && (entry->st == ADM_ADMITTED || entry->st == ADM_SUSPECT);
          if (ok && (!entry->ep_ok || entry->ep_port != direct->ep_port
                     || memcmp (entry->ep_ip, direct->ep_ip, 16)))
            {
              if (entry->ep_ok)
                entry->ep_sw++;
              memcpy (entry->ep_ip, direct->ep_ip, 16);
              entry->ep_port = direct->ep_port;
              entry->ep_ok = true;
            }
          adm_unlock (adm);
          if (!ok)
            continue;
        }
      AdvSes *peer = session_get (adv, direct->mac);
      if (!peer)
        continue;
      peer->active = true;
      sync_peer (adv, peer, structure_changed ? local : NULL, direct,
                 udp, cry, rt, cfg, now);
    }
  AdvSes *peer, *next;
  HASH_ITER (hh, adv->sessions, peer, next)
  {
    if (!peer->active)
      adv_ses_drop (adv, peer->mac);
    else
      peer->active = false;
  }
}
