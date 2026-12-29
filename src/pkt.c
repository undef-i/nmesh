#include "pkt.h"
#include "packet.h"
#include <linux/virtio_net.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint64_t
u64_rd (const uint8_t *s)
{
  return ((uint64_t)s[0] << 56) | ((uint64_t)s[1] << 48)
         | ((uint64_t)s[2] << 40) | ((uint64_t)s[3] << 32)
         | ((uint64_t)s[4] << 24) | ((uint64_t)s[5] << 16)
         | ((uint64_t)s[6] << 8) | (uint64_t)s[7];
}

static uint32_t
u32_rd (const uint8_t *s)
{
  return ((uint32_t)s[0] << 24) | ((uint32_t)s[1] << 16)
         | ((uint32_t)s[2] << 8) | (uint32_t)s[3];
}

static void
u64_wr (uint8_t *dst, uint64_t v)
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
u16_wr (uint8_t *dst, uint16_t v)
{
  dst[0] = (uint8_t)(v >> 8);
  dst[1] = (uint8_t)v;
}

static void
u32_wr (uint8_t *dst, uint32_t v)
{
  dst[0] = (uint8_t)(v >> 24);
  dst[1] = (uint8_t)(v >> 16);
  dst[2] = (uint8_t)(v >> 8);
  dst[3] = (uint8_t)v;
}

void
hdr_bld (uint8_t pkt_type, uint8_t rel_f, uint8_t hop_c,
         uint8_t hdr[PKT_CH_SZ])
{
  if (rel_f != 0)
    hdr[0] = (uint8_t)(PKT_TF_REL
                       | (pkt_type == PT_FRAG ? PKT_TF_FRAG : 0U)
                       | (hop_c & PKT_TF_HOP_MASK));
  else
    hdr[0] = (uint8_t)(pkt_type & PKT_TF_TYPE_MASK);
}

#define VM_NONE 0U
#define VM_CSUM 1U
#define VM_GSO 2U
#define VM_RAW 3U

static uint16_t
le16_rd (const uint8_t *s)
{
  return (uint16_t)(s[0] | ((uint16_t)s[1] << 8));
}

static bool
eth_csum_exp (const uint8_t *eth, size_t eth_len, uint16_t *csum_start,
              uint16_t *csum_off, uint16_t *hdr_len)
{
  if (!eth || eth_len < 14U + 20U)
    return false;
  size_t l3 = 14U;
  uint16_t et = (uint16_t)(((uint16_t)eth[12] << 8) | eth[13]);
  if (et == 0x8100U || et == 0x88a8U)
    {
      if (eth_len < 18U + 20U)
        return false;
      et = (uint16_t)(((uint16_t)eth[16] << 8) | eth[17]);
      l3 = 18U;
    }
  const uint8_t *ip = eth + l3;
  size_t ip_hl;
  uint8_t proto;
  if (et == 0x0800U && (ip[0] >> 4) == 4U)
    {
      ip_hl = (size_t)(ip[0] & 0x0fU) * 4U;
      if (ip_hl < 20U || l3 + ip_hl + 8U > eth_len)
        return false;
      proto = ip[9];
    }
  else if (et == 0x86ddU && (ip[0] >> 4) == 6U)
    {
      ip_hl = 40U;
      if (l3 + ip_hl + 8U > eth_len)
        return false;
      proto = ip[6];
    }
  else
    return false;
  const uint8_t *l4 = ip + ip_hl;
  size_t l4_hl;
  if (proto == 6U)
    {
      if (l3 + ip_hl + 20U > eth_len)
        return false;
      l4_hl = (size_t)(l4[12] >> 4) * 4U;
      if (l4_hl < 20U || l3 + ip_hl + l4_hl > eth_len)
        return false;
      *csum_off = 16U;
    }
  else if (proto == 17U)
    {
      l4_hl = 8U;
      *csum_off = 6U;
    }
  else
    return false;
  *csum_start = (uint16_t)(l3 + ip_hl);
  *hdr_len = (uint16_t)(l3 + ip_hl + l4_hl);
  return true;
}

static size_t
vnet_meta_enc (const uint8_t *vnet, size_t vnet_len,
               uint8_t meta[PKT_VNET_META_MAX])
{
  if (!vnet || vnet_len < 10U)
    return 0;
  uint8_t flags = vnet[0];
  uint8_t gso_t = vnet[1];
  uint16_t hdr_len = le16_rd (vnet + 2);
  uint16_t gso_sz = le16_rd (vnet + 4);
  uint16_t csum_start = le16_rd (vnet + 6);
  uint16_t csum_off = le16_rd (vnet + 8);
  const uint8_t *eth = vnet + 10;
  size_t eth_len = vnet_len - 10U;
  if (flags == 0 && gso_t == 0 && hdr_len == 0 && gso_sz == 0
      && csum_start == 0 && csum_off == 0)
    {
      meta[0] = VM_NONE;
      return 1;
    }
  uint16_t exp_start = 0, exp_off = 0, exp_hdr = 0;
  bool exp_ok = eth_csum_exp (eth, eth_len, &exp_start, &exp_off, &exp_hdr);
  if (exp_ok && flags == VIRTIO_NET_HDR_F_NEEDS_CSUM && csum_start == exp_start
      && csum_off == exp_off)
    {
      if (gso_t == 0 && gso_sz == 0
          && (hdr_len == 0 || hdr_len == exp_hdr))
        {
          meta[0] = VM_CSUM;
          return 1;
        }
      uint8_t base = gso_t & ~VIRTIO_NET_HDR_GSO_ECN;
      if ((base == VIRTIO_NET_HDR_GSO_TCPV4 || base == VIRTIO_NET_HDR_GSO_TCPV6
           || base == VIRTIO_NET_HDR_GSO_UDP_L4)
          && gso_sz && hdr_len >= exp_hdr && hdr_len <= eth_len)
        {
          meta[0] = VM_GSO;
          meta[1] = gso_t;
          meta[2] = (uint8_t)gso_sz;
          meta[3] = (uint8_t)(gso_sz >> 8);
          return 4;
        }
    }
  meta[0] = VM_RAW;
  memcpy (meta + 1, vnet, 10U);
  return PKT_VNET_META_MAX;
}

size_t
pkt_vnet_meta_len (const uint8_t *vnet, size_t vnet_len)
{
  uint8_t meta[PKT_VNET_META_MAX];
  return vnet_meta_enc (vnet, vnet_len, meta);
}

static bool
vnet_meta_dec (const uint8_t *meta, size_t meta_avail, uint8_t *eth,
               size_t eth_len, size_t *meta_len)
{
  if (!meta || meta_avail < 1U || !eth)
    return false;
  uint8_t *vh = eth - 10;
  uint8_t kind = meta[0];
  if (kind == VM_NONE)
    {
      memset (vh, 0, 10U);
      *meta_len = 1;
      return true;
    }
  if (kind == VM_RAW)
    {
      if (meta_avail < PKT_VNET_META_MAX)
        return false;
      memmove (vh, meta + 1, 10U);
      *meta_len = PKT_VNET_META_MAX;
      return true;
    }
  if (kind != VM_CSUM && kind != VM_GSO)
    return false;
  if (kind == VM_GSO && meta_avail < 4U)
    return false;
  uint16_t csum_start = 0, csum_off = 0, hdr_len = 0;
  if (!eth_csum_exp (eth, eth_len, &csum_start, &csum_off, &hdr_len))
    return false;
  memset (vh, 0, 10U);
  vh[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM;
  if (kind == VM_GSO)
    {
      vh[1] = meta[1];
      vh[4] = meta[2];
      vh[5] = meta[3];
    }
  vh[2] = (uint8_t)hdr_len;
  vh[3] = (uint8_t)(hdr_len >> 8);
  vh[6] = (uint8_t)csum_start;
  vh[7] = (uint8_t)(csum_start >> 8);
  vh[8] = (uint8_t)csum_off;
  vh[9] = (uint8_t)(csum_off >> 8);
  *meta_len = (kind == VM_GSO) ? 4U : 1U;
  return true;
}

static uint8_t *
pkt_enc_stage (uint8_t *buf, const uint8_t hdr[PKT_CH_SZ],
               const uint8_t *payload, size_t pl_len)
{
  uint8_t *ct_ptr = buf + PKT_NONCE_SZ + PKT_MAC_SZ;
  memcpy (ct_ptr, hdr, PKT_CH_SZ);
  memcpy (ct_ptr + PKT_CH_SZ, payload, pl_len);
  return ct_ptr;
}

static uint8_t *
pkt_enc_finish (uint8_t *buf, size_t pl_len,
                const uint8_t nonce[PKT_NONCE_SZ],
                const uint8_t mac[PKT_MAC_SZ], size_t *out_len)
{
  memcpy (buf, nonce, PKT_NONCE_SZ);
  memcpy (buf + PKT_NONCE_SZ, mac, PKT_MAC_SZ);
  *out_len = PKT_HDR_SZ + pl_len;
  return buf;
}

uint8_t *
pkt_enc_psk (Cry *s, const uint8_t hdr[PKT_CH_SZ], const uint8_t *payload,
             size_t pl_len, uint8_t *buf, size_t *out_len)
{
  if (!s)
    {
      if (out_len)
        *out_len = 0;
      return NULL;
    }
  uint8_t nonce[PKT_NONCE_SZ], mac[PKT_MAC_SZ];
  uint8_t *ct_ptr = pkt_enc_stage (buf, hdr, payload, pl_len);
  cry_enc (s, ct_ptr, pl_len + PKT_CH_SZ, NULL, 0, nonce, mac, ct_ptr);
  return pkt_enc_finish (buf, pl_len, nonce, mac, out_len);
}

uint8_t *
pkt_enc_to (Cry *s, const uint8_t dst_mac[6], const uint8_t hdr[PKT_CH_SZ],
            const uint8_t *payload, size_t pl_len, uint8_t *buf,
            size_t *out_len)
{
  uint8_t nonce[PKT_NONCE_SZ], mac[PKT_MAC_SZ];
  uint8_t *ct_ptr = pkt_enc_stage (buf, hdr, payload, pl_len);
  if (cry_enc_to (s, dst_mac, ct_ptr, pl_len + PKT_CH_SZ, NULL, 0, nonce,
                  mac, ct_ptr)
      != 0)
    {
      if (out_len)
        *out_len = 0;
      return NULL;
    }
  return pkt_enc_finish (buf, pl_len, nonce, mac, out_len);
}

uint8_t *
data_bld_zc_cnt_key (const CryKey *k, uint8_t *ipv6_ptr_start,
                     size_t ipv6_len, uint8_t rel_f, uint8_t hop_c,
                     uint64_t cnt, size_t *out_len)
{
  if (!k || !k->is_val)
    {
      if (out_len)
        *out_len = 0;
      return NULL;
    }
  uint8_t *payload = ipv6_ptr_start;
  size_t pl_len = ipv6_len;
  uint8_t meta[PKT_VNET_META_MAX];
  size_t meta_len = vnet_meta_enc (payload, pl_len, meta);
  if (meta_len == 0)
    {
      if (out_len)
        *out_len = 0;
      return NULL;
    }
  uint8_t *eth = payload + 10U;
  uint8_t *inner_ptr = eth - PKT_CH_SZ - meta_len;
  uint8_t *pkt_ptr = inner_ptr - PKT_NONCE_SZ - PKT_MAC_SZ;
  hdr_bld (PT_DATA, rel_f, hop_c, inner_ptr);
  memcpy (inner_ptr + PKT_CH_SZ, meta, meta_len);
  size_t ct_len = PKT_CH_SZ + meta_len + (pl_len - 10U);
  if (cry_key_enc_cnt (k, cnt, inner_ptr, ct_len, NULL, 0, pkt_ptr,
                       pkt_ptr + PKT_NONCE_SZ, inner_ptr)
      != 0)
    {
      if (out_len)
        *out_len = 0;
      return NULL;
    }
  *out_len = PKT_NONCE_SZ + PKT_MAC_SZ + ct_len;
  return pkt_ptr;
}

uint8_t *
data_bld_zc_cnt (Cry *s, uint8_t *ipv6_ptr_start, size_t ipv6_len,
                 uint8_t rel_f, uint8_t hop_c, uint64_t cnt,
                 const uint8_t dst_mac[6], size_t *out_len)
{
  CryKey k;
  if (!cry_tx_key_get (s, dst_mac, &k))
    {
      if (out_len)
        *out_len = 0;
      return NULL;
    }
  uint8_t *out = data_bld_zc_cnt_key (&k, ipv6_ptr_start, ipv6_len, rel_f,
                                      hop_c, cnt, out_len);
  cry_key_clr (&k);
  return out;
}

uint8_t *
data_bld_zc (Cry *s, uint8_t *ipv6_ptr_start, size_t ipv6_len, uint8_t rel_f,
             uint8_t hop_c, const uint8_t dst_mac[6], size_t *out_len)
{
  return data_bld_zc_cnt (s, ipv6_ptr_start, ipv6_len, rel_f, hop_c,
                          cry_cnt_take (s, 1), dst_mac, out_len);
}

uint8_t *
frag_bld_zc_key (Cry *s, const CryKey *k, uint8_t *chunk_ptr,
                 size_t chunk_len, uint32_t msg_id, size_t off, bool mf,
                 uint8_t rel_f, const uint8_t dest_mac[6], uint8_t hop_c,
                 size_t *out_len)
{
  if (!k || !k->is_val)
    {
      if (out_len)
        *out_len = 0;
      return NULL;
    }
  if ((off % FRAG_OFF_UNIT) != 0 || off / FRAG_OFF_UNIT > FRAG_OFF_MASK)
    return NULL;
  uint8_t *payload = chunk_ptr;
  size_t pl_len = chunk_len;
  payload -= sizeof (FragHdr);
  u32_wr (payload, msg_id);
  uint16_t off_mf
      = (uint16_t)((off / FRAG_OFF_UNIT) | (mf ? FRAG_MF_MASK : 0U));
  u16_wr (payload + 4, off_mf);
  pl_len += sizeof (FragHdr);
  if (rel_f != 0 && dest_mac != NULL)
    {
      payload -= 6;
      memcpy (payload, dest_mac, 6);
      pl_len += 6;
    }
  uint8_t *pkt_ptr = payload - PKT_HDR_SZ;
  uint8_t *inner_ptr = payload - PKT_CH_SZ;
  uint8_t hdr[PKT_CH_SZ];
  hdr_bld (PT_FRAG, rel_f, hop_c, hdr);
  memcpy (inner_ptr, hdr, PKT_CH_SZ);
  if (cry_key_enc_cnt (k, cry_cnt_take (s, 1), inner_ptr,
                       pl_len + PKT_CH_SZ, NULL, 0, pkt_ptr,
                       pkt_ptr + PKT_NONCE_SZ, inner_ptr)
      != 0)
    {
      if (out_len)
        *out_len = 0;
      return NULL;
    }
  *out_len = PKT_HDR_SZ + pl_len;
  return pkt_ptr;
}

uint8_t *
frag_bld_zc (Cry *s, uint8_t *chunk_ptr, size_t chunk_len, uint32_t msg_id,
             size_t off, bool mf, uint8_t rel_f, const uint8_t dest_mac[6],
             uint8_t hop_c, const uint8_t dst_mac[6], size_t *out_len)
{
  CryKey k;
  if (!cry_tx_key_get (s, dst_mac, &k))
    {
      if (out_len)
        *out_len = 0;
      return NULL;
    }
  uint8_t *out = frag_bld_zc_key (s, &k, chunk_ptr, chunk_len, msg_id, off,
                                  mf, rel_f, dest_mac, hop_c, out_len);
  cry_key_clr (&k);
  return out;
}

uint8_t *
stat_req_bld (Cry *s, uint32_t req_id, const uint8_t dst_mac[6],
              uint8_t *buf, size_t *out_len)
{
  uint8_t payload[4];
  u32_wr (payload, req_id);
  uint8_t hdr[PKT_CH_SZ];
  hdr_bld (PT_STAT_REQ, 0, 32, hdr);
  if (!dst_mac)
    return pkt_enc_psk (s, hdr, payload, sizeof (payload), buf, out_len);
  return pkt_enc_to (s, dst_mac, hdr, payload, sizeof (payload), buf, out_len);
}

uint8_t *
stat_rsp_bld (Cry *s, uint32_t req_id, uint64_t total_len, uint64_t off,
              const uint8_t *chunk, size_t chunk_len,
              const uint8_t dst_mac[6], uint8_t *buf, size_t *out_len)
{
  if (!chunk || chunk_len > STAT_RSP_CHUNK_MAX)
    return NULL;
  uint8_t payload[PKT_PT_MAX];
  u32_wr (payload, req_id);
  u64_wr (payload + 4, off);
  u64_wr (payload + 12, total_len);
  memcpy (payload + sizeof (StatHdr), chunk, chunk_len);
  uint8_t hdr[PKT_CH_SZ];
  hdr_bld (PT_STAT_RSP, 0, 32, hdr);
  if (!dst_mac)
    return pkt_enc_psk (s, hdr, payload, sizeof (StatHdr) + chunk_len, buf,
                        out_len);
  return pkt_enc_to (s, dst_mac, hdr, payload, sizeof (StatHdr) + chunk_len,
                     buf, out_len);
}

static int
pkt_dec_prep (uint8_t *raw, size_t raw_len, uint8_t *pt_buf, size_t pt_len,
              const uint8_t **nonce, const uint8_t **mac,
              const uint8_t **ct, size_t *ct_len, uint8_t **pt)
{
  if (raw_len < PKT_HDR_SZ)
    return -1;
  *nonce = raw;
  *mac = raw + PKT_NONCE_SZ;
  *ct = raw + PKT_NONCE_SZ + PKT_MAC_SZ;
  *ct_len = raw_len - PKT_NONCE_SZ - PKT_MAC_SZ;
  if (*ct_len < PKT_CH_SZ)
    return -1;
  *pt = pt_buf ? pt_buf + 8U : (raw + PKT_NONCE_SZ + PKT_MAC_SZ);
  size_t pt_cap = pt_buf ? (pt_len > 8U ? pt_len - 8U : 0U) : *ct_len;
  if (*ct_len > pt_cap)
    return -1;
  return 0;
}

static bool
pkt_hdr_fill (const uint8_t *pt, size_t ct_len, PktHdr *hdr_out,
              uint8_t **pt_out, size_t *pt_len_out)
{
  uint8_t tf = pt[0];
  if ((tf & PKT_TF_REL) != 0)
    {
      hdr_out->pkt_type = (tf & PKT_TF_FRAG) != 0 ? PT_FRAG : PT_DATA;
      hdr_out->rel_f = 1;
      hdr_out->hop_c = (uint8_t)(tf & PKT_TF_HOP_MASK);
    }
  else
    {
      hdr_out->pkt_type = (uint8_t)(tf & PKT_TF_TYPE_MASK);
      hdr_out->rel_f = 0;
      hdr_out->hop_c = 32;
    }
  if (hdr_out->pkt_type != PT_DATA)
    {
      *pt_out = (uint8_t *)pt + PKT_CH_SZ;
      *pt_len_out = ct_len - PKT_CH_SZ;
      return true;
    }
  if (ct_len < PKT_CH_SZ + 1U + 14U)
    return false;
  size_t meta_len = 0;
  uint8_t kind = pt[PKT_CH_SZ];
  size_t meta_guess = (kind == VM_GSO)    ? 4U
                      : (kind == VM_RAW)  ? PKT_VNET_META_MAX
                                          : 1U;
  if (ct_len < PKT_CH_SZ + meta_guess + 14U)
    return false;
  uint8_t *eth = (uint8_t *)pt + PKT_CH_SZ + meta_guess;
  size_t eth_len = ct_len - PKT_CH_SZ - meta_guess;
  if (!vnet_meta_dec (pt + PKT_CH_SZ, ct_len - PKT_CH_SZ, eth, eth_len,
                      &meta_len)
      || meta_len != meta_guess)
    return false;
  *pt_out = eth - 10U;
  *pt_len_out = eth_len + 10U;
  return true;
}

int
pkt_dec_key (const CryKey *k, uint8_t *raw, size_t raw_len, PktHdr *hdr_out,
             uint8_t **pt_out, size_t *pt_len_out)
{
  const uint8_t *nonce, *mac, *ct;
  size_t ct_len;
  uint8_t *pt;
  if (pkt_dec_prep (raw, raw_len, NULL, 0, &nonce, &mac, &ct, &ct_len, &pt)
      != 0)
    return -1;
  if (cry_key_dec (k, ct, ct_len, NULL, 0, nonce, mac, pt) != 0)
    return -1;
  return pkt_hdr_fill (pt, ct_len, hdr_out, pt_out, pt_len_out) ? 0 : -1;
}

bool
data_bld_zc_cnt_key4 (const CryKey *k, uint8_t *frame[4], size_t frame_len[4],
                      uint8_t rel_f, uint8_t hop_c, uint64_t cnt[4],
                      uint8_t *out_ptr[4], size_t out_len[4])
{
  if (!k || !k->is_val)
    return false;
  CryEncItm itm[4];
  for (int j = 0; j < 4; j++)
    {
      uint8_t meta[PKT_VNET_META_MAX];
      size_t meta_len = vnet_meta_enc (frame[j], frame_len[j], meta);
      if (meta_len == 0)
        return false;
      uint8_t *eth = frame[j] + 10U;
      uint8_t *inner_ptr = eth - PKT_CH_SZ - meta_len;
      hdr_bld (PT_DATA, rel_f, hop_c, inner_ptr);
      memcpy (inner_ptr + PKT_CH_SZ, meta, meta_len);
      itm[j].pt = inner_ptr;
      itm[j].pt_len = PKT_CH_SZ + meta_len + (frame_len[j] - 10U);
      itm[j].ad = NULL;
      itm[j].ad_len = 0;
      itm[j].cnt = cnt[j];
      itm[j].nonce = inner_ptr - PKT_NONCE_SZ - PKT_MAC_SZ;
      itm[j].mac = itm[j].nonce + PKT_NONCE_SZ;
      itm[j].ct = inner_ptr;
      itm[j].pt2 = NULL;
      itm[j].pt2_len = 0;
      itm[j].ct2 = NULL;
      out_ptr[j] = itm[j].nonce;
      out_len[j] = PKT_NONCE_SZ + PKT_MAC_SZ + itm[j].pt_len;
    }
  return cry_key_enc_cnt4 (k, itm) == 0;
}

bool
data_bld_seg_key (const CryKey *k, uint8_t *head, size_t head_len,
                  uint8_t *pl, size_t pl_len, uint8_t rel_f, uint8_t hop_c,
                  uint64_t cnt, uint8_t **out_ptr, size_t *out_len)
{
  if (!k || !k->is_val || head_len < 10U)
    return false;
  uint8_t meta[PKT_VNET_META_MAX];
  size_t meta_len = vnet_meta_enc (head, head_len, meta);
  if (meta_len == 0)
    return false;
  uint8_t *eth = head + 10U;
  uint8_t *inner_ptr = eth - PKT_CH_SZ - meta_len;
  hdr_bld (PT_DATA, rel_f, hop_c, inner_ptr);
  memcpy (inner_ptr + PKT_CH_SZ, meta, meta_len);
  size_t part_len = PKT_CH_SZ + meta_len + (head_len - 10U);
  uint8_t *pkt_ptr = inner_ptr - PKT_NONCE_SZ - PKT_MAC_SZ;
  if (cry_key_enc_cnt2 (k, cnt, inner_ptr, part_len, pl, pl_len, pkt_ptr,
                        pkt_ptr + PKT_NONCE_SZ, inner_ptr)
      != 0)
    return false;
  *out_ptr = pkt_ptr;
  *out_len = PKT_NONCE_SZ + PKT_MAC_SZ + part_len;
  return true;
}

bool
data_bld_seg_key4 (const CryKey *k, uint8_t *head[4], size_t head_len[4],
                   uint8_t *pl[4], size_t pl_len[4], uint8_t rel_f,
                   uint8_t hop_c, uint64_t cnt[4], uint8_t *out_ptr[4],
                   size_t out_len[4])
{
  if (!k || !k->is_val)
    return false;
  CryEncItm itm[4];
  for (int j = 0; j < 4; j++)
    {
      if (head_len[j] < 10U)
        return false;
      uint8_t meta[PKT_VNET_META_MAX];
      size_t meta_len = vnet_meta_enc (head[j], head_len[j], meta);
      if (meta_len == 0)
        return false;
      uint8_t *eth = head[j] + 10U;
      uint8_t *inner_ptr = eth - PKT_CH_SZ - meta_len;
      hdr_bld (PT_DATA, rel_f, hop_c, inner_ptr);
      memcpy (inner_ptr + PKT_CH_SZ, meta, meta_len);
      itm[j].pt = inner_ptr;
      itm[j].pt_len = PKT_CH_SZ + meta_len + (head_len[j] - 10U);
      itm[j].pt2 = pl[j];
      itm[j].pt2_len = pl_len[j];
      itm[j].ad = NULL;
      itm[j].ad_len = 0;
      itm[j].cnt = cnt[j];
      itm[j].nonce = inner_ptr - PKT_NONCE_SZ - PKT_MAC_SZ;
      itm[j].mac = itm[j].nonce + PKT_NONCE_SZ;
      itm[j].ct = inner_ptr;
      itm[j].ct2 = pl[j];
      out_ptr[j] = itm[j].nonce;
      out_len[j] = PKT_NONCE_SZ + PKT_MAC_SZ + itm[j].pt_len;
    }
  return cry_key_enc_cnt4 (k, itm) == 0;
}

void
pkt_dec_key4 (const CryKey *k, uint8_t *raw[4], size_t raw_len[4],
              PktHdr hdr_out[4], uint8_t *pt_out[4], size_t pt_len_out[4],
              int rc[4])
{
  CryDecItm itm[4];
  for (int j = 0; j < 4; j++)
    {
      rc[j] = -1;
      const uint8_t *nonce, *mac, *ct;
      size_t ct_len;
      uint8_t *pt;
      if (pkt_dec_prep (raw[j], raw_len[j], NULL, 0, &nonce, &mac, &ct,
                        &ct_len, &pt)
          != 0)
        {
          itm[j].ct = raw[j];
          itm[j].ct_len = 0;
          itm[j].ad = NULL;
          itm[j].ad_len = 0;
          itm[j].nonce = raw[j];
          itm[j].mac = raw[j];
          itm[j].pt = raw[j];
          continue;
        }
      itm[j].ct = ct;
      itm[j].ct_len = ct_len;
      itm[j].ad = NULL;
      itm[j].ad_len = 0;
      itm[j].nonce = nonce;
      itm[j].mac = mac;
      itm[j].pt = pt;
    }
  cry_key_dec4 (k, itm);
  for (int j = 0; j < 4; j++)
    if (itm[j].rc == 0)
      {
        if (pkt_hdr_fill (itm[j].pt, itm[j].ct_len, &hdr_out[j],
                          &pt_out[j], &pt_len_out[j]))
          rc[j] = 0;
      }
}

int
pkt_dec (Cry *s, uint8_t *raw, size_t raw_len, uint8_t *pt_buf,
         size_t pt_len, PktHdr *hdr_out, uint8_t **pt_out, size_t *pt_len_out)
{
  const uint8_t *nonce, *mac, *ct;
  size_t ct_len;
  uint8_t *pt;
  if (pkt_dec_prep (raw, raw_len, pt_buf, pt_len, &nonce, &mac, &ct,
                    &ct_len, &pt)
      != 0)
    return -1;
  if (cry_dec (s, ct, ct_len, NULL, 0, nonce, mac, pt) != 0)
    return -1;
  return pkt_hdr_fill (pt, ct_len, hdr_out, pt_out, pt_len_out) ? 0 : -1;
}

int
pkt_dec_from (Cry *s, const uint8_t src_mac[6], uint8_t *raw, size_t raw_len,
              uint8_t *pt_buf, size_t pt_len, PktHdr *hdr_out,
              uint8_t **pt_out, size_t *pt_len_out,
              bool *used_psk, uint8_t matched_mac[6], int *fail)
{
  const uint8_t *nonce, *mac, *ct;
  size_t ct_len;
  uint8_t *pt;
  if (fail)
    *fail = 0;
  if (pkt_dec_prep (raw, raw_len, pt_buf, pt_len, &nonce, &mac, &ct,
                    &ct_len, &pt)
      != 0)
    {
      if (fail)
        *fail = PKT_DEC_FAIL_PRE;
      return -1;
    }
  bool psk = false;
  if (matched_mac)
    memset (matched_mac, 0, 6);
  bool sid_hit = false;
  if (cry_dec_from (s, src_mac, ct, ct_len, NULL, 0, nonce, mac, pt,
                    matched_mac, &sid_hit)
      != 0)
    {
      if (cry_dec (s, ct, ct_len, NULL, 0, nonce, mac, pt) != 0)
        {
          if (fail)
            *fail = sid_hit ? PKT_DEC_FAIL_AUTH : PKT_DEC_FAIL_UNK;
          return -1;
        }
      psk = true;
    }
  if (used_psk)
    *used_psk = psk;
  return pkt_hdr_fill (pt, ct_len, hdr_out, pt_out, pt_len_out) ? 0 : -1;
}

int
pkt_prs_stat_req (const uint8_t *pt, size_t pt_len, uint32_t *req_id)
{
  if (!pt || pt_len < 4 || !req_id)
    return -1;
  *req_id = u32_rd (pt);
  return 0;
}

int
pkt_prs_stat_rsp (const uint8_t *pt, size_t pt_len, uint32_t *req_id,
                  uint64_t *off, uint64_t *total_len, const uint8_t **chunk,
                  size_t *chunk_len)
{
  if (!pt || pt_len < sizeof (StatHdr) || !req_id || !off || !total_len
      || !chunk || !chunk_len)
    return -1;
  *req_id = u32_rd (pt);
  *off = u64_rd (pt + 4);
  *total_len = u64_rd (pt + 12);
  *chunk = pt + sizeof (StatHdr);
  *chunk_len = pt_len - sizeof (StatHdr);
  return 0;
}
