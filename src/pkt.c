#include "pkt.h"
#include "packet.h"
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
  hdr[0] = (uint8_t)(pkt_type & PKT_TF_TYPE_MASK);
  if (rel_f != 0)
    hdr[0] |= PKT_TF_REL;
  hdr[1] = hop_c;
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
  uint8_t *pkt_ptr = payload - PKT_HDR_SZ;
  uint8_t *inner_ptr = payload - PKT_CH_SZ;
  uint8_t hdr[PKT_CH_SZ];
  hdr_bld (PT_DATA, rel_f, hop_c, hdr);
  memcpy (inner_ptr, hdr, PKT_CH_SZ);
  if (cry_key_enc_cnt (k, cnt, inner_ptr, pl_len + PKT_CH_SZ, NULL, 0,
                       pkt_ptr, pkt_ptr + PKT_NONCE_SZ, inner_ptr)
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
  *pt = pt_buf ? pt_buf : (raw + PKT_NONCE_SZ + PKT_MAC_SZ);
  size_t pt_cap = pt_buf ? pt_len : *ct_len;
  if (*ct_len > pt_cap)
    return -1;
  return 0;
}

static void
pkt_hdr_fill (const uint8_t *pt, size_t ct_len, PktHdr *hdr_out,
              uint8_t **pt_out, size_t *pt_len_out)
{
  uint8_t tf = pt[0];
  hdr_out->pkt_type = (uint8_t)(tf & PKT_TF_TYPE_MASK);
  hdr_out->rel_f = (uint8_t)((tf & PKT_TF_REL) != 0);
  hdr_out->hop_c = pt[1];
  *pt_out = (uint8_t *)pt + PKT_CH_SZ;
  *pt_len_out = ct_len - PKT_CH_SZ;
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
  pkt_hdr_fill (pt, ct_len, hdr_out, pt_out, pt_len_out);
  return 0;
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
      uint8_t *inner_ptr = frame[j] - PKT_CH_SZ;
      hdr_bld (PT_DATA, rel_f, hop_c, inner_ptr);
      itm[j].pt = inner_ptr;
      itm[j].pt_len = frame_len[j] + PKT_CH_SZ;
      itm[j].ad = NULL;
      itm[j].ad_len = 0;
      itm[j].cnt = cnt[j];
      itm[j].nonce = frame[j] - PKT_HDR_SZ;
      itm[j].mac = frame[j] - PKT_HDR_SZ + PKT_NONCE_SZ;
      itm[j].ct = inner_ptr;
      itm[j].pt2 = NULL;
      itm[j].pt2_len = 0;
      itm[j].ct2 = NULL;
      out_ptr[j] = frame[j] - PKT_HDR_SZ;
      out_len[j] = PKT_HDR_SZ + frame_len[j];
    }
  return cry_key_enc_cnt4 (k, itm) == 0;
}

bool
data_bld_seg_key (const CryKey *k, uint8_t *head, size_t head_len,
                  uint8_t *pl, size_t pl_len, uint8_t rel_f, uint8_t hop_c,
                  uint64_t cnt, uint8_t **out_ptr, size_t *out_len)
{
  if (!k || !k->is_val)
    return false;
  uint8_t *inner_ptr = head - PKT_CH_SZ;
  hdr_bld (PT_DATA, rel_f, hop_c, inner_ptr);
  if (cry_key_enc_cnt2 (k, cnt, inner_ptr, head_len + PKT_CH_SZ, pl, pl_len,
                        head - PKT_HDR_SZ,
                        head - PKT_HDR_SZ + PKT_NONCE_SZ, inner_ptr)
      != 0)
    return false;
  *out_ptr = head - PKT_HDR_SZ;
  *out_len = PKT_HDR_SZ + head_len;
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
      uint8_t *inner_ptr = head[j] - PKT_CH_SZ;
      hdr_bld (PT_DATA, rel_f, hop_c, inner_ptr);
      itm[j].pt = inner_ptr;
      itm[j].pt_len = head_len[j] + PKT_CH_SZ;
      itm[j].pt2 = pl[j];
      itm[j].pt2_len = pl_len[j];
      itm[j].ad = NULL;
      itm[j].ad_len = 0;
      itm[j].cnt = cnt[j];
      itm[j].nonce = head[j] - PKT_HDR_SZ;
      itm[j].mac = head[j] - PKT_HDR_SZ + PKT_NONCE_SZ;
      itm[j].ct = inner_ptr;
      itm[j].ct2 = pl[j];
      out_ptr[j] = head[j] - PKT_HDR_SZ;
      out_len[j] = PKT_HDR_SZ + head_len[j];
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
        pkt_hdr_fill (itm[j].pt, itm[j].ct_len, &hdr_out[j], &pt_out[j],
                      &pt_len_out[j]);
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
  pkt_hdr_fill (pt, ct_len, hdr_out, pt_out, pt_len_out);
  return 0;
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
  pkt_hdr_fill (pt, ct_len, hdr_out, pt_out, pt_len_out);
  return 0;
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
