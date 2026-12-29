#include "crypto.h"
#include "agvaes.h"
#include "compat.h"
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#if defined(__aarch64__)
#include <sys/auxv.h>
#include <asm/hwcap.h>
#include "aegis.h"
int aegis256_pick_best_implementation (void);
int aegis128l_pick_best_implementation (void) { return 0; }
int aegis128x2_pick_best_implementation (void) { return 0; }
int aegis128x4_pick_best_implementation (void) { return 0; }
int aegis256x2_pick_best_implementation (void) { return 0; }
int aegis256x4_pick_best_implementation (void) { return 0; }
#endif

_Static_assert (CRY_KX_PUB_SZ == crypto_scalarmult_BYTES,
                "x25519 public key size");
_Static_assert (CRY_KX_SEC_SZ == crypto_scalarmult_SCALARBYTES,
                "x25519 secret key size");
#define AG_KEY_SZ 32
#define CRY_KDF_DOM_KEY_L2H 4U
#define CRY_KDF_DOM_KEY_H2L 5U
#define CRY_KDF_DOM_SID_L2H 6U
#define CRY_KDF_DOM_SID_H2L 7U
#define AG_NONCE_SZ 32
#define AG_MAC_SZ 32

_Static_assert (sizeof (((CryPeer *)0)->tx_key) == AG_KEY_SZ,
                "session key size must equal the AEAD key size");
_Static_assert (CRY_NONCE_WIRE_SZ == 16, "wire nonce size");
_Static_assert (CRY_MAC_SZ == 16, "wire mac size");

typedef struct
{
  uint8_t b[16];
} AgBlk;

typedef struct
{
  AgBlk s[6];
} AgSt;

static uint8_t ag_sbox[256];
static uint32_t ag_te[4][256];
static bool ag_sbox_ok;
static bool ag_hw;
static AgVaesEnc4Fn ag_vaes_enc4;
static AgVaesDec4Fn ag_vaes_dec4;
static int ag_vaes_w;

static uint8_t
ag_xtime (uint8_t x)
{
  return (uint8_t)((x << 1) ^ ((x & 0x80) ? 0x1b : 0));
}

static uint8_t
ag_gmul (uint8_t a, uint8_t b)
{
  uint8_t p = 0;
  for (int i = 0; i < 8; i++)
    {
      if (b & 1)
        p ^= a;
      a = ag_xtime (a);
      b >>= 1;
    }
  return p;
}

static void
ag_sbox_init (void)
{
  if (ag_sbox_ok)
    return;
  for (int i = 0; i < 256; i++)
    {
      uint8_t inv = 0;
      if (i != 0)
        {
          uint8_t r = 1, base = (uint8_t)i;
          int e = 254;
          while (e)
            {
              if (e & 1)
                r = ag_gmul (r, base);
              base = ag_gmul (base, base);
              e >>= 1;
            }
          inv = r;
        }
      uint8_t v = inv;
      v ^= (uint8_t)((inv << 1) | (inv >> 7));
      v ^= (uint8_t)((inv << 2) | (inv >> 6));
      v ^= (uint8_t)((inv << 3) | (inv >> 5));
      v ^= (uint8_t)((inv << 4) | (inv >> 4));
      ag_sbox[i] = (uint8_t)(v ^ 0x63);
    }
  for (int i = 0; i < 256; i++)
    {
      uint8_t a = ag_sbox[i], x = ag_xtime (a), y = (uint8_t)(x ^ a);
      ag_te[0][i] = (uint32_t)x | (uint32_t)a << 8 | (uint32_t)a << 16
                    | (uint32_t)y << 24;
      ag_te[1][i] = (uint32_t)y | (uint32_t)x << 8 | (uint32_t)a << 16
                    | (uint32_t)a << 24;
      ag_te[2][i] = (uint32_t)a | (uint32_t)y << 8 | (uint32_t)x << 16
                    | (uint32_t)a << 24;
      ag_te[3][i] = (uint32_t)a | (uint32_t)a << 8 | (uint32_t)y << 16
                    | (uint32_t)x << 24;
    }
  ag_sbox_ok = true;
}

static void
ag_rnd_soft (uint8_t out[16], const uint8_t in[16], const uint8_t k[16])
{
  uint8_t ib[16], kb[16];
  memcpy (ib, in, 16);
  memcpy (kb, k, 16);
  for (int c = 0; c < 4; c++)
    {
      uint32_t v = ag_te[0][ib[4 * c]]
                   ^ ag_te[1][ib[4 * ((c + 1) & 3) + 1]]
                   ^ ag_te[2][ib[4 * ((c + 2) & 3) + 2]]
                   ^ ag_te[3][ib[4 * ((c + 3) & 3) + 3]];
      uint32_t kw;
      memcpy (&kw, kb + 4 * c, 4);
      v ^= kw;
      memcpy (out + 4 * c, &v, 4);
    }
}

#if defined(__x86_64__)
#include <cpuid.h>
#include <immintrin.h>
static bool
ag_cpuid_aesni (void)
{
  unsigned int a, b, c, d;
  if (!__get_cpuid (1, &a, &b, &c, &d))
    return false;
  return (c & bit_AES) != 0;
}
#endif

static void
ag_rnd (uint8_t out[16], const uint8_t in[16], const uint8_t k[16])
{
  ag_rnd_soft (out, in, k);
}

static void
ag_xor (AgBlk *o, const AgBlk *a, const AgBlk *b)
{
  uint64_t x, y;
  memcpy (&x, a->b, 8);
  memcpy (&y, b->b, 8);
  x ^= y;
  memcpy (o->b, &x, 8);
  memcpy (&x, a->b + 8, 8);
  memcpy (&y, b->b + 8, 8);
  x ^= y;
  memcpy (o->b + 8, &x, 8);
}

static void
ag_upd (AgSt *st, const AgBlk *d)
{
  AgBlk tmp = st->s[5];
  ag_rnd (st->s[5].b, st->s[4].b, st->s[5].b);
  ag_rnd (st->s[4].b, st->s[3].b, st->s[4].b);
  ag_rnd (st->s[3].b, st->s[2].b, st->s[3].b);
  ag_rnd (st->s[2].b, st->s[1].b, st->s[2].b);
  ag_rnd (st->s[1].b, st->s[0].b, st->s[1].b);
  ag_rnd (tmp.b, tmp.b, st->s[0].b);
  ag_xor (&st->s[0], &tmp, d);
}

static void
ag_init (AgSt *st, const uint8_t key[AG_KEY_SZ],
         const uint8_t nonce[AG_NONCE_SZ])
{
  static const uint8_t c0_[16] = { 0x00, 0x01, 0x01, 0x02, 0x03, 0x05,
                                   0x08, 0x0d, 0x15, 0x22, 0x37, 0x59,
                                   0x90, 0xe9, 0x79, 0x62 };
  static const uint8_t c1_[16] = { 0xdb, 0x3d, 0x18, 0x55, 0x6d, 0xc2,
                                   0x2f, 0xf1, 0x20, 0x11, 0x31, 0x42,
                                   0x73, 0xb5, 0x28, 0xdd };
  AgBlk c0, c1, k0, k1, n0, n1, k0n0, k1n1;
  memcpy (c0.b, c0_, 16);
  memcpy (c1.b, c1_, 16);
  memcpy (k0.b, key, 16);
  memcpy (k1.b, key + 16, 16);
  memcpy (n0.b, nonce, 16);
  memcpy (n1.b, nonce + 16, 16);
  ag_xor (&k0n0, &k0, &n0);
  ag_xor (&k1n1, &k1, &n1);
  st->s[0] = k0n0;
  st->s[1] = k1n1;
  st->s[2] = c1;
  st->s[3] = c0;
  ag_xor (&st->s[4], &k0, &c0);
  ag_xor (&st->s[5], &k1, &c1);
  for (int i = 0; i < 4; i++)
    {
      ag_upd (st, &k0);
      ag_upd (st, &k1);
      ag_upd (st, &k0n0);
      ag_upd (st, &k1n1);
    }
}

static void
ag_absorb (AgSt *st, const uint8_t *src)
{
  AgBlk m;
  memcpy (m.b, src, 16);
  ag_upd (st, &m);
}

static void
ag_absorb_ad (AgSt *st, const uint8_t *ad, size_t ad_len)
{
  size_t i = 0;
  for (; i + 32 <= ad_len; i += 32)
    {
      ag_absorb (st, ad + i);
      ag_absorb (st, ad + i + 16);
    }
  for (; i + 16 <= ad_len; i += 16)
    ag_absorb (st, ad + i);
  if (ad_len % 16)
    {
      uint8_t pad[16] = { 0 };
      memcpy (pad, ad + i, ad_len % 16);
      ag_absorb (st, pad);
    }
}

static void
ag_ks (const AgSt *st, AgBlk *o)
{
  for (int h = 0; h < 2; h++)
    {
      uint64_t s5, s4, s1, s2, s3, v;
      memcpy (&s5, st->s[5].b + 8 * h, 8);
      memcpy (&s4, st->s[4].b + 8 * h, 8);
      memcpy (&s1, st->s[1].b + 8 * h, 8);
      memcpy (&s2, st->s[2].b + 8 * h, 8);
      memcpy (&s3, st->s[3].b + 8 * h, 8);
      v = s5 ^ s4 ^ s1 ^ (s2 & s3);
      memcpy (o->b + 8 * h, &v, 8);
    }
}

static void
ag_mac (AgSt *st, uint8_t mac[AG_MAC_SZ], uint64_t ad_len, uint64_t m_len)
{
  AgBlk tmp;
  uint64_t ab = ad_len << 3, mb = m_len << 3;
  for (int i = 0; i < 8; i++)
    {
      tmp.b[i] = (uint8_t)(ab >> (8 * i));
      tmp.b[8 + i] = (uint8_t)(mb >> (8 * i));
    }
  ag_xor (&tmp, &tmp, &st->s[3]);
  for (int i = 0; i < 7; i++)
    ag_upd (st, &tmp);
  AgBlk t = st->s[0];
  ag_xor (&t, &t, &st->s[1]);
  ag_xor (&t, &t, &st->s[2]);
  memcpy (mac, t.b, 16);
  t = st->s[3];
  ag_xor (&t, &t, &st->s[4]);
  ag_xor (&t, &t, &st->s[5]);
  memcpy (mac + 16, t.b, 16);
}

static void
ag_enc_soft (uint8_t *ct, uint8_t mac[AG_MAC_SZ], const uint8_t *pt,
             size_t pt_len, const uint8_t *ad, size_t ad_len,
             const uint8_t nonce[AG_NONCE_SZ],
             const uint8_t key[AG_KEY_SZ])
{
  AgSt st;
  ag_init (&st, key, nonce);
  ag_absorb_ad (&st, ad, ad_len);
  size_t i = 0;
  for (; i + 16 <= pt_len; i += 16)
    {
      AgBlk m, o;
      memcpy (m.b, pt + i, 16);
      ag_ks (&st, &o);
      ag_xor (&o, &o, &m);
      memcpy (ct + i, o.b, 16);
      ag_upd (&st, &m);
    }
  if (pt_len % 16)
    {
      uint8_t pad[16] = { 0 };
      memcpy (pad, pt + i, pt_len % 16);
      AgBlk m, o;
      memcpy (m.b, pad, 16);
      ag_ks (&st, &o);
      ag_xor (&o, &o, &m);
      memcpy (ct + i, o.b, pt_len % 16);
      ag_upd (&st, &m);
    }
  ag_mac (&st, mac, ad_len, pt_len);
}

static void
ag_enc_soft2 (uint8_t *ct, uint8_t *ct2, uint8_t mac[AG_MAC_SZ],
              const uint8_t *pt, size_t pt_len, uint8_t *pt2, size_t pt2_len,
              const uint8_t nonce[AG_NONCE_SZ],
              const uint8_t key[AG_KEY_SZ])
{
  AgSt st;
  ag_init (&st, key, nonce);
  size_t tot = pt_len + pt2_len;
  size_t i = 0;
  for (; i + 16 <= tot; i += 16)
    {
      uint8_t blk[16];
      if (i + 16 <= pt_len)
        memcpy (blk, pt + i, 16);
      else if (i >= pt_len)
        memcpy (blk, pt2 + (i - pt_len), 16);
      else
        {
          memcpy (blk, pt + i, pt_len - i);
          memcpy (blk + (pt_len - i), pt2, 16 - (pt_len - i));
        }
      AgBlk m, o;
      memcpy (m.b, blk, 16);
      ag_ks (&st, &o);
      ag_xor (&o, &o, &m);
      if (i + 16 <= pt_len)
        memcpy (ct + i, o.b, 16);
      else if (i >= pt_len)
        memcpy (ct2 + (i - pt_len), o.b, 16);
      else
        {
          memcpy (ct + i, o.b, pt_len - i);
          memcpy (ct2, o.b + (pt_len - i), 16 - (pt_len - i));
        }
      ag_upd (&st, &m);
    }
  if (tot % 16)
    {
      uint8_t pad[16] = { 0 };
      size_t rem = tot - i;
      if (i < pt_len)
        {
          size_t a = pt_len - i;
          if (a > rem)
            a = rem;
          memcpy (pad, pt + i, a);
          if (rem > a)
            memcpy (pad + a, pt2, rem - a);
        }
      else
        memcpy (pad, pt2 + (i - pt_len), rem);
      AgBlk m, o;
      memcpy (m.b, pad, 16);
      ag_ks (&st, &o);
      ag_xor (&o, &o, &m);
      if (i < pt_len)
        {
          size_t a = pt_len - i;
          if (a > rem)
            a = rem;
          memcpy (ct + i, o.b, a);
          if (rem > a)
            memcpy (ct2, o.b + a, rem - a);
        }
      else
        memcpy (ct2 + (i - pt_len), o.b, rem);
      ag_upd (&st, &m);
    }
  ag_mac (&st, mac, 0, tot);
}

static int
ag_dec_soft (uint8_t *pt, const uint8_t *ct, size_t ct_len,
             const uint8_t mac[AG_MAC_SZ], const uint8_t *ad, size_t ad_len,
             const uint8_t nonce[AG_NONCE_SZ],
             const uint8_t key[AG_KEY_SZ])
{
  AgSt st;
  ag_init (&st, key, nonce);
  ag_absorb_ad (&st, ad, ad_len);
  size_t i = 0;
  for (; i + 16 <= ct_len; i += 16)
    {
      AgBlk cb, m, o;
      memcpy (cb.b, ct + i, 16);
      ag_ks (&st, &o);
      ag_xor (&m, &cb, &o);
      memcpy (pt + i, m.b, 16);
      ag_upd (&st, &m);
    }
  if (ct_len % 16)
    {
      uint8_t pad[16] = { 0 };
      memcpy (pad, ct + i, ct_len % 16);
      AgBlk cb, m, o;
      memcpy (cb.b, pad, 16);
      ag_ks (&st, &o);
      ag_xor (&m, &cb, &o);
      memcpy (pt + i, m.b, ct_len % 16);
      memset (m.b + (ct_len % 16), 0, 16 - (ct_len % 16));
      ag_upd (&st, &m);
    }
  uint8_t calc[AG_MAC_SZ];
  ag_mac (&st, calc, ad_len, ct_len);
  if (crypto_verify_16 (calc, mac) != 0)
    {
      return -1;
    }
  return 0;
}


static void
ag_init4_soft (AgSt st[4], const uint8_t key[AG_KEY_SZ],
               const uint8_t *nonce[4])
{
  static const uint8_t c0_[16] = { 0x00, 0x01, 0x01, 0x02, 0x03, 0x05,
                                   0x08, 0x0d, 0x15, 0x22, 0x37, 0x59,
                                   0x90, 0xe9, 0x79, 0x62 };
  static const uint8_t c1_[16] = { 0xdb, 0x3d, 0x18, 0x55, 0x6d, 0xc2,
                                   0x2f, 0xf1, 0x20, 0x11, 0x31, 0x42,
                                   0x73, 0xb5, 0x28, 0xdd };
  AgBlk c0, c1, k0, k1;
  memcpy (c0.b, c0_, 16);
  memcpy (c1.b, c1_, 16);
  memcpy (k0.b, key, 16);
  memcpy (k1.b, key + 16, 16);
  AgBlk d[4][4];
  for (int j = 0; j < 4; j++)
    {
      AgBlk n0, n1;
      memcpy (n0.b, nonce[j], 16);
      memcpy (n1.b, nonce[j] + 16, 16);
      d[j][0] = k0;
      d[j][1] = k1;
      ag_xor (&d[j][2], &k0, &n0);
      ag_xor (&d[j][3], &k1, &n1);
      st[j].s[0] = d[j][2];
      st[j].s[1] = d[j][3];
      st[j].s[2] = c1;
      st[j].s[3] = c0;
      ag_xor (&st[j].s[4], &k0, &c0);
      ag_xor (&st[j].s[5], &k1, &c1);
    }
  for (int i = 0; i < 16; i++)
    for (int j = 0; j < 4; j++)
      ag_upd (&st[j], &d[j][i & 3]);
}

static void
ag_absorb_ad4_soft (AgSt st[4], const uint8_t *ad[4], const size_t ad_len[4])
{
  size_t max_blk = 0;
  for (int j = 0; j < 4; j++)
    if ((ad_len[j] + 15) / 16 > max_blk)
      max_blk = (ad_len[j] + 15) / 16;
  for (size_t b = 0; b < max_blk; b++)
    for (int j = 0; j < 4; j++)
      {
        size_t i = b * 16;
        if (i + 16 <= ad_len[j])
          ag_absorb (&st[j], ad[j] + i);
        else if (i < ad_len[j])
          {
            uint8_t pad[16] = { 0 };
            memcpy (pad, ad[j] + i, ad_len[j] - i);
            ag_absorb (&st[j], pad);
          }
      }
}

static void
ag_mac4_soft (AgSt st[4], uint8_t *mac[4], const size_t ad_len[4],
              const size_t m_len[4])
{
  AgBlk tmp[4];
  for (int j = 0; j < 4; j++)
    {
      uint64_t ab = (uint64_t)ad_len[j] << 3, mb = (uint64_t)m_len[j] << 3;
      for (int i = 0; i < 8; i++)
        {
          tmp[j].b[i] = (uint8_t)(ab >> (8 * i));
          tmp[j].b[8 + i] = (uint8_t)(mb >> (8 * i));
        }
      ag_xor (&tmp[j], &tmp[j], &st[j].s[3]);
    }
  for (int i = 0; i < 7; i++)
    for (int j = 0; j < 4; j++)
      ag_upd (&st[j], &tmp[j]);
  for (int j = 0; j < 4; j++)
    {
      AgBlk t = st[j].s[0];
      ag_xor (&t, &t, &st[j].s[1]);
      ag_xor (&t, &t, &st[j].s[2]);
      memcpy (mac[j], t.b, 16);
      t = st[j].s[3];
      ag_xor (&t, &t, &st[j].s[4]);
      ag_xor (&t, &t, &st[j].s[5]);
      memcpy (mac[j] + 16, t.b, 16);
    }
}

static void
ag_enc4_soft (uint8_t *ct[4], uint8_t *ct2[4], uint8_t *mac[4],
              const uint8_t *pt[4], const size_t pt_len[4],
              uint8_t *pt2[4], const size_t pt2_len[4],
              const uint8_t *ad[4], const size_t ad_len[4],
              const uint8_t *nonce[4], const uint8_t key[AG_KEY_SZ])
{
  AgSt st[4];
  ag_init4_soft (st, key, nonce);
  ag_absorb_ad4_soft (st, ad, ad_len);
  size_t tot[4];
  size_t max_blk = 0;
  for (int j = 0; j < 4; j++)
    {
      tot[j] = pt_len[j] + pt2_len[j];
      if (tot[j] / 16 > max_blk)
        max_blk = tot[j] / 16;
    }
  for (size_t b = 0; b < max_blk; b++)
    for (int j = 0; j < 4; j++)
      if (b < tot[j] / 16)
        {
          size_t i = b * 16;
          AgBlk m, o;
          if (i + 16 <= pt_len[j])
            memcpy (m.b, pt[j] + i, 16);
          else if (i >= pt_len[j])
            memcpy (m.b, pt2[j] + (i - pt_len[j]), 16);
          else
            {
              memcpy (m.b, pt[j] + i, pt_len[j] - i);
              memcpy (m.b + (pt_len[j] - i), pt2[j], 16 - (pt_len[j] - i));
            }
          ag_ks (&st[j], &o);
          ag_xor (&o, &o, &m);
          if (i + 16 <= pt_len[j])
            memcpy (ct[j] + i, o.b, 16);
          else if (i >= pt_len[j])
            memcpy (ct2[j] + (i - pt_len[j]), o.b, 16);
          else
            {
              memcpy (ct[j] + i, o.b, pt_len[j] - i);
              memcpy (ct2[j], o.b + (pt_len[j] - i), 16 - (pt_len[j] - i));
            }
          ag_upd (&st[j], &m);
        }
  for (int j = 0; j < 4; j++)
    if (tot[j] % 16)
      {
        size_t i = tot[j] - tot[j] % 16;
        size_t rem = tot[j] - i;
        uint8_t pad[16] = { 0 };
        if (i < pt_len[j])
          {
            size_t a = pt_len[j] - i;
            if (a > rem)
              a = rem;
            memcpy (pad, pt[j] + i, a);
            if (rem > a)
              memcpy (pad + a, pt2[j], rem - a);
          }
        else
          memcpy (pad, pt2[j] + (i - pt_len[j]), rem);
        AgBlk m, o;
        memcpy (m.b, pad, 16);
        ag_ks (&st[j], &o);
        ag_xor (&o, &o, &m);
        if (i < pt_len[j])
          {
            size_t a = pt_len[j] - i;
            if (a > rem)
              a = rem;
            memcpy (ct[j] + i, o.b, a);
            if (rem > a)
              memcpy (ct2[j], o.b + a, rem - a);
          }
        else
          memcpy (ct2[j] + (i - pt_len[j]), o.b, rem);
        ag_upd (&st[j], &m);
      }
  ag_mac4_soft (st, mac, ad_len, tot);
}

static void
ag_dec4_soft (uint8_t *pt[4], const uint8_t *ct[4], const size_t ct_len[4],
              const uint8_t *mac[4], const uint8_t *ad[4],
              const size_t ad_len[4], const uint8_t *nonce[4],
              const uint8_t key[AG_KEY_SZ], int rc[4])
{
  AgSt st[4];
  ag_init4_soft (st, key, nonce);
  ag_absorb_ad4_soft (st, ad, ad_len);
  size_t max_blk = 0;
  for (int j = 0; j < 4; j++)
    if (ct_len[j] / 16 > max_blk)
      max_blk = ct_len[j] / 16;
  for (size_t b = 0; b < max_blk; b++)
    for (int j = 0; j < 4; j++)
      if (b < ct_len[j] / 16)
        {
          AgBlk cb, m, o;
          memcpy (cb.b, ct[j] + b * 16, 16);
          ag_ks (&st[j], &o);
          ag_xor (&m, &cb, &o);
          memcpy (pt[j] + b * 16, m.b, 16);
          ag_upd (&st[j], &m);
        }
  for (int j = 0; j < 4; j++)
    if (ct_len[j] % 16)
      {
        size_t i = ct_len[j] - ct_len[j] % 16;
        uint8_t pad[16] = { 0 };
        memcpy (pad, ct[j] + i, ct_len[j] % 16);
        AgBlk cb, m, o;
        memcpy (cb.b, pad, 16);
        ag_ks (&st[j], &o);
        ag_xor (&m, &cb, &o);
        memcpy (pt[j] + i, m.b, ct_len[j] % 16);
        memset (m.b + (ct_len[j] % 16), 0, 16 - (ct_len[j] % 16));
        ag_upd (&st[j], &m);
      }
  uint8_t calc[4][AG_MAC_SZ];
  uint8_t *calc_ptr[4] = { calc[0], calc[1], calc[2], calc[3] };
  ag_mac4_soft (st, calc_ptr, ad_len, ct_len);
  for (int j = 0; j < 4; j++)
    {
      if (crypto_verify_16 (calc[j], mac[j]) != 0)
        {
          rc[j] = -1;
        }
      else
        rc[j] = 0;
    }
}

#if defined(__x86_64__)
__attribute__ ((target ("aes"))) static inline void
agh_upd (__m128i st[6], __m128i d)
{
  __m128i tmp = st[5];
  st[5] = _mm_aesenc_si128 (st[4], st[5]);
  st[4] = _mm_aesenc_si128 (st[3], st[4]);
  st[3] = _mm_aesenc_si128 (st[2], st[3]);
  st[2] = _mm_aesenc_si128 (st[1], st[2]);
  st[1] = _mm_aesenc_si128 (st[0], st[1]);
  st[0] = _mm_xor_si128 (_mm_aesenc_si128 (tmp, st[0]), d);
}

__attribute__ ((target ("aes"))) static void
agh_init (__m128i st[6], const uint8_t key[AG_KEY_SZ],
          const uint8_t nonce[AG_NONCE_SZ])
{
  static const uint8_t c0_[16] = { 0x00, 0x01, 0x01, 0x02, 0x03, 0x05,
                                   0x08, 0x0d, 0x15, 0x22, 0x37, 0x59,
                                   0x90, 0xe9, 0x79, 0x62 };
  static const uint8_t c1_[16] = { 0xdb, 0x3d, 0x18, 0x55, 0x6d, 0xc2,
                                   0x2f, 0xf1, 0x20, 0x11, 0x31, 0x42,
                                   0x73, 0xb5, 0x28, 0xdd };
  __m128i c0 = _mm_loadu_si128 ((const __m128i *)(const void *)c0_);
  __m128i c1 = _mm_loadu_si128 ((const __m128i *)(const void *)c1_);
  __m128i k0 = _mm_loadu_si128 ((const __m128i *)(const void *)key);
  __m128i k1 = _mm_loadu_si128 ((const __m128i *)(const void *)(key + 16));
  __m128i n0 = _mm_loadu_si128 ((const __m128i *)(const void *)nonce);
  __m128i n1 = _mm_loadu_si128 ((const __m128i *)(const void *)(nonce + 16));
  __m128i k0n0 = _mm_xor_si128 (k0, n0);
  __m128i k1n1 = _mm_xor_si128 (k1, n1);
  st[0] = k0n0;
  st[1] = k1n1;
  st[2] = c1;
  st[3] = c0;
  st[4] = _mm_xor_si128 (k0, c0);
  st[5] = _mm_xor_si128 (k1, c1);
  for (int i = 0; i < 4; i++)
    {
      agh_upd (st, k0);
      agh_upd (st, k1);
      agh_upd (st, k0n0);
      agh_upd (st, k1n1);
    }
}

__attribute__ ((target ("aes"))) static void
agh_absorb_ad (__m128i st[6], const uint8_t *ad, size_t ad_len)
{
  size_t i = 0;
  for (; i + 16 <= ad_len; i += 16)
    agh_upd (st, _mm_loadu_si128 ((const __m128i *)(const void *)(ad + i)));
  if (ad_len % 16)
    {
      uint8_t pad[16] = { 0 };
      memcpy (pad, ad + i, ad_len % 16);
      agh_upd (st, _mm_loadu_si128 ((const __m128i *)(const void *)pad));
    }
}

__attribute__ ((target ("aes"))) static inline __m128i
agh_ks (const __m128i st[6])
{
  return _mm_xor_si128 (
      _mm_xor_si128 (_mm_xor_si128 (st[5], st[4]), st[1]),
      _mm_and_si128 (st[2], st[3]));
}

__attribute__ ((target ("aes"))) static void
agh_mac (__m128i st[6], uint8_t mac[AG_MAC_SZ], uint64_t ad_len,
         uint64_t m_len)
{
  __m128i tmp = _mm_set_epi64x ((long long)(m_len << 3),
                                (long long)(ad_len << 3));
  tmp = _mm_xor_si128 (tmp, st[3]);
  for (int i = 0; i < 7; i++)
    agh_upd (st, tmp);
  _mm_storeu_si128 ((__m128i *)(void *)mac,
                    _mm_xor_si128 (_mm_xor_si128 (st[2], st[1]), st[0]));
  _mm_storeu_si128 ((__m128i *)(void *)(mac + 16),
                    _mm_xor_si128 (_mm_xor_si128 (st[5], st[4]), st[3]));
}

__attribute__ ((target ("aes"))) static void
agh_enc_det (uint8_t *ct, uint8_t mac[AG_MAC_SZ], const uint8_t *pt,
             size_t pt_len, const uint8_t *ad, size_t ad_len,
             const uint8_t nonce[AG_NONCE_SZ],
             const uint8_t key[AG_KEY_SZ])
{
  __m128i st[6];
  agh_init (st, key, nonce);
  agh_absorb_ad (st, ad, ad_len);
  size_t i = 0;
  for (; i + 16 <= pt_len; i += 16)
    {
      __m128i m = _mm_loadu_si128 ((const __m128i *)(const void *)(pt + i));
      _mm_storeu_si128 ((__m128i *)(void *)(ct + i),
                        _mm_xor_si128 (agh_ks (st), m));
      agh_upd (st, m);
    }
  if (pt_len % 16)
    {
      uint8_t pad[16] = { 0 };
      memcpy (pad, pt + i, pt_len % 16);
      __m128i m = _mm_loadu_si128 ((const __m128i *)(const void *)pad);
      __m128i o = _mm_xor_si128 (agh_ks (st), m);
      uint8_t out[16];
      _mm_storeu_si128 ((__m128i *)(void *)out, o);
      memcpy (ct + i, out, pt_len % 16);
      agh_upd (st, m);
    }
  agh_mac (st, mac, ad_len, pt_len);
}

__attribute__ ((target ("aes"))) static void
agh_enc_det2 (uint8_t *ct, uint8_t *ct2, uint8_t mac[AG_MAC_SZ],
              const uint8_t *pt, size_t pt_len, uint8_t *pt2, size_t pt2_len,
              const uint8_t nonce[AG_NONCE_SZ],
              const uint8_t key[AG_KEY_SZ])
{
  __m128i st[6];
  agh_init (st, key, nonce);
  size_t tot = pt_len + pt2_len;
  size_t i = 0;
  for (; i + 16 <= tot; i += 16)
    {
      __m128i m;
      if (i + 16 <= pt_len)
        m = _mm_loadu_si128 ((const __m128i *)(const void *)(pt + i));
      else if (i >= pt_len)
        m = _mm_loadu_si128 (
            (const __m128i *)(const void *)(pt2 + (i - pt_len)));
      else
        {
          uint8_t blk[16];
          memcpy (blk, pt + i, pt_len - i);
          memcpy (blk + (pt_len - i), pt2, 16 - (pt_len - i));
          m = _mm_loadu_si128 ((const __m128i *)(const void *)blk);
        }
      __m128i o = _mm_xor_si128 (agh_ks (st), m);
      if (i + 16 <= pt_len)
        _mm_storeu_si128 ((__m128i *)(void *)(ct + i), o);
      else if (i >= pt_len)
        _mm_storeu_si128 ((__m128i *)(void *)(ct2 + (i - pt_len)), o);
      else
        {
          uint8_t out[16];
          _mm_storeu_si128 ((__m128i *)(void *)out, o);
          memcpy (ct + i, out, pt_len - i);
          memcpy (ct2, out + (pt_len - i), 16 - (pt_len - i));
        }
      agh_upd (st, m);
    }
  if (tot % 16)
    {
      uint8_t pad[16] = { 0 };
      size_t rem = tot - i;
      if (i < pt_len)
        {
          size_t a = pt_len - i;
          if (a > rem)
            a = rem;
          memcpy (pad, pt + i, a);
          if (rem > a)
            memcpy (pad + a, pt2, rem - a);
        }
      else
        memcpy (pad, pt2 + (i - pt_len), rem);
      __m128i m = _mm_loadu_si128 ((const __m128i *)(const void *)pad);
      uint8_t out[16];
      _mm_storeu_si128 ((__m128i *)(void *)out,
                        _mm_xor_si128 (agh_ks (st), m));
      if (i < pt_len)
        {
          size_t a = pt_len - i;
          if (a > rem)
            a = rem;
          memcpy (ct + i, out, a);
          if (rem > a)
            memcpy (ct2, out + a, rem - a);
        }
      else
        memcpy (ct2 + (i - pt_len), out, rem);
      agh_upd (st, m);
    }
  agh_mac (st, mac, 0, tot);
}

__attribute__ ((target ("aes"))) static int
agh_dec_det (uint8_t *pt, const uint8_t *ct, size_t ct_len,
             const uint8_t mac[AG_MAC_SZ], const uint8_t *ad, size_t ad_len,
             const uint8_t nonce[AG_NONCE_SZ],
             const uint8_t key[AG_KEY_SZ])
{
  __m128i st[6];
  agh_init (st, key, nonce);
  agh_absorb_ad (st, ad, ad_len);
  size_t i = 0;
  for (; i + 16 <= ct_len; i += 16)
    {
      __m128i cb = _mm_loadu_si128 ((const __m128i *)(const void *)(ct + i));
      __m128i m = _mm_xor_si128 (cb, agh_ks (st));
      _mm_storeu_si128 ((__m128i *)(void *)(pt + i), m);
      agh_upd (st, m);
    }
  if (ct_len % 16)
    {
      uint8_t pad[16] = { 0 };
      memcpy (pad, ct + i, ct_len % 16);
      __m128i cb = _mm_loadu_si128 ((const __m128i *)(const void *)pad);
      __m128i m = _mm_xor_si128 (cb, agh_ks (st));
      uint8_t out[16];
      _mm_storeu_si128 ((__m128i *)(void *)out, m);
      memcpy (pt + i, out, ct_len % 16);
      for (size_t j = ct_len % 16; j < 16; j++)
        out[j] = 0;
      agh_upd (st, _mm_loadu_si128 ((const __m128i *)(const void *)out));
    }
  uint8_t calc[AG_MAC_SZ];
  agh_mac (st, calc, ad_len, ct_len);
  if (crypto_verify_16 (calc, mac) != 0)
    {
      return -1;
    }
  return 0;
}
__attribute__ ((target ("aes"))) static void
agh_init2 (__m128i st[2][6], const uint8_t key[AG_KEY_SZ],
           const uint8_t *nonce[2])
{
  static const uint8_t c0_[16] = { 0x00, 0x01, 0x01, 0x02, 0x03, 0x05,
                                   0x08, 0x0d, 0x15, 0x22, 0x37, 0x59,
                                   0x90, 0xe9, 0x79, 0x62 };
  static const uint8_t c1_[16] = { 0xdb, 0x3d, 0x18, 0x55, 0x6d, 0xc2,
                                   0x2f, 0xf1, 0x20, 0x11, 0x31, 0x42,
                                   0x73, 0xb5, 0x28, 0xdd };
  __m128i c0 = _mm_loadu_si128 ((const __m128i *)(const void *)c0_);
  __m128i c1 = _mm_loadu_si128 ((const __m128i *)(const void *)c1_);
  __m128i k0 = _mm_loadu_si128 ((const __m128i *)(const void *)key);
  __m128i k1 = _mm_loadu_si128 ((const __m128i *)(const void *)(key + 16));
  __m128i d[2][4];
  for (int j = 0; j < 2; j++)
    {
      __m128i n0
          = _mm_loadu_si128 ((const __m128i *)(const void *)nonce[j]);
      __m128i n1 = _mm_loadu_si128 (
          (const __m128i *)(const void *)(nonce[j] + 16));
      d[j][0] = k0;
      d[j][1] = k1;
      d[j][2] = _mm_xor_si128 (k0, n0);
      d[j][3] = _mm_xor_si128 (k1, n1);
      st[j][0] = d[j][2];
      st[j][1] = d[j][3];
      st[j][2] = c1;
      st[j][3] = c0;
      st[j][4] = _mm_xor_si128 (k0, c0);
      st[j][5] = _mm_xor_si128 (k1, c1);
    }
  for (int i = 0; i < 16; i++)
    for (int j = 0; j < 2; j++)
      agh_upd (st[j], d[j][i & 3]);
}

__attribute__ ((target ("aes"))) static void
agh_absorb_ad2 (__m128i st[2][6], const uint8_t *ad[2], const size_t ad_len[2])
{
  size_t max_blk = 0;
  for (int j = 0; j < 2; j++)
    if ((ad_len[j] + 15) / 16 > max_blk)
      max_blk = (ad_len[j] + 15) / 16;
  for (size_t b = 0; b < max_blk; b++)
    for (int j = 0; j < 2; j++)
      {
        size_t i = b * 16;
        if (i + 16 <= ad_len[j])
          agh_upd (st[j],
                   _mm_loadu_si128 ((const __m128i *)(const void *)(ad[j] + i)));
        else if (i < ad_len[j])
          {
            uint8_t pad[16] = { 0 };
            memcpy (pad, ad[j] + i, ad_len[j] - i);
            agh_upd (st[j], _mm_loadu_si128 ((const __m128i *)(const void *)pad));
          }
      }
}

__attribute__ ((target ("aes"))) static void
agh_mac2 (__m128i st[2][6], uint8_t *mac[2], const size_t ad_len[2],
          const size_t m_len[2])
{
  __m128i tmp[2];
  for (int j = 0; j < 2; j++)
    tmp[j] = _mm_xor_si128 (
        _mm_set_epi64x ((long long)(m_len[j] << 3),
                        (long long)(ad_len[j] << 3)),
        st[j][3]);
  for (int i = 0; i < 7; i++)
    for (int j = 0; j < 2; j++)
      agh_upd (st[j], tmp[j]);
  for (int j = 0; j < 2; j++)
    {
      _mm_storeu_si128 ((__m128i *)(void *)mac[j],
                        _mm_xor_si128 (_mm_xor_si128 (st[j][2], st[j][1]),
                                       st[j][0]));
      _mm_storeu_si128 ((__m128i *)(void *)(mac[j] + 16),
                        _mm_xor_si128 (_mm_xor_si128 (st[j][5], st[j][4]),
                                       st[j][3]));
    }
}

static inline void
agh_copy_partial (uint8_t *dst, const uint8_t *src, size_t len)
{
  if (len >= 8)
    {
      memcpy (dst, src, 8);
      memcpy (dst + len - 8, src + len - 8, 8);
    }
  else if (len >= 4)
    {
      memcpy (dst, src, 4);
      memcpy (dst + len - 4, src + len - 4, 4);
    }
  else
    memcpy (dst, src, len);
}

__attribute__ ((target ("aes"))) static void
agh_enc2_det (uint8_t *ct[2], uint8_t *ct2[2], uint8_t *mac[2],
              const uint8_t *pt[2], const size_t pt_len[2],
              uint8_t *pt2[2], const size_t pt2_len[2],
              const uint8_t *ad[2], const size_t ad_len[2],
              const uint8_t *nonce[2], const uint8_t key[AG_KEY_SZ])
{
  __m128i st[2][6];
  agh_init2 (st, key, nonce);
  agh_absorb_ad2 (st, ad, ad_len);
  size_t split = pt_len[0] % 16;
  size_t prefix = (16 - split) % 16;
  if (pt_len[0] == pt_len[1] && pt2_len[0] == pt2_len[1]
      && (!pt2_len[0] || pt2_len[0] >= prefix))
    {
      const uint8_t *src[2] = { pt[0], pt[1] };
      uint8_t *dst[2] = { ct[0], ct[1] };
      size_t len = pt_len[0];
      if (pt2_len[0])
        {
          size_t offset = len - split;
          for (size_t pos = 0; pos < offset; pos += 16)
            for (int lane = 0; lane < 2; lane++)
              {
                __m128i plain = _mm_loadu_si128 (
                    (const __m128i *)(const void *)(pt[lane] + pos));
                _mm_storeu_si128 ((__m128i *)(void *)(ct[lane] + pos),
                                  _mm_xor_si128 (agh_ks (st[lane]), plain));
                agh_upd (st[lane], plain);
              }
          for (int lane = 0; lane < 2; lane++)
            {
              if (split)
                {
                  uint8_t block[16];
                  agh_copy_partial (block, pt[lane] + offset, split);
                  agh_copy_partial (block + split, pt2[lane], prefix);
                  __m128i plain = _mm_loadu_si128 ((const __m128i *)(void *)block);
                  _mm_storeu_si128 ((__m128i *)(void *)block,
                                    _mm_xor_si128 (agh_ks (st[lane]), plain));
                  agh_upd (st[lane], plain);
                  agh_copy_partial (ct[lane] + offset, block, split);
                  agh_copy_partial (ct2[lane], block + split, prefix);
                }
              src[lane] = pt2[lane] + prefix;
              dst[lane] = ct2[lane] + prefix;
            }
          len = pt2_len[0] - prefix;
        }
      __m128i a0 = st[0][0], a1 = st[0][1], a2 = st[0][2], a3 = st[0][3],
              a4 = st[0][4], a5 = st[0][5];
      __m128i b0 = st[1][0], b1 = st[1][1], b2 = st[1][2], b3 = st[1][3],
              b4 = st[1][4], b5 = st[1][5];
      size_t i = 0;
      for (; i + 16 <= len; i += 16)
        {
          __m128i ma = _mm_loadu_si128 (
              (const __m128i *)(const void *)(src[0] + i));
          __m128i mb = _mm_loadu_si128 (
              (const __m128i *)(const void *)(src[1] + i));
          _mm_storeu_si128 (
              (__m128i *)(void *)(dst[0] + i),
              _mm_xor_si128 (_mm_xor_si128 (_mm_xor_si128 (a5, a4), a1),
                             _mm_xor_si128 (_mm_and_si128 (a2, a3), ma)));
          _mm_storeu_si128 (
              (__m128i *)(void *)(dst[1] + i),
              _mm_xor_si128 (_mm_xor_si128 (_mm_xor_si128 (b5, b4), b1),
                             _mm_xor_si128 (_mm_and_si128 (b2, b3), mb)));
          __m128i ta = a5, tb = b5;
          a5 = _mm_aesenc_si128 (a4, a5);
          b5 = _mm_aesenc_si128 (b4, b5);
          a4 = _mm_aesenc_si128 (a3, a4);
          b4 = _mm_aesenc_si128 (b3, b4);
          a3 = _mm_aesenc_si128 (a2, a3);
          b3 = _mm_aesenc_si128 (b2, b3);
          a2 = _mm_aesenc_si128 (a1, a2);
          b2 = _mm_aesenc_si128 (b1, b2);
          a1 = _mm_aesenc_si128 (a0, a1);
          b1 = _mm_aesenc_si128 (b0, b1);
          a0 = _mm_xor_si128 (_mm_aesenc_si128 (ta, a0), ma);
          b0 = _mm_xor_si128 (_mm_aesenc_si128 (tb, b0), mb);
        }
      st[0][0] = a0; st[0][1] = a1; st[0][2] = a2;
      st[0][3] = a3; st[0][4] = a4; st[0][5] = a5;
      st[1][0] = b0; st[1][1] = b1; st[1][2] = b2;
      st[1][3] = b3; st[1][4] = b4; st[1][5] = b5;
      for (int j = 0; j < 2; j++)
        if (len % 16)
          {
            uint8_t pad[16] = { 0 };
            agh_copy_partial (pad, src[j] + i, len % 16);
            __m128i m
                = _mm_loadu_si128 ((const __m128i *)(const void *)pad);
            uint8_t out[16];
            _mm_storeu_si128 ((__m128i *)(void *)out,
                              _mm_xor_si128 (agh_ks (st[j]), m));
            agh_copy_partial (dst[j] + i, out, len % 16);
            agh_upd (st[j], m);
          }
      size_t tot2[2] = { pt_len[0] + pt2_len[0], pt_len[1] + pt2_len[1] };
      agh_mac2 (st, mac, ad_len, tot2);
      return;
    }
  size_t tot[2];
  size_t max_blk = 0;
  for (int j = 0; j < 2; j++)
    {
      tot[j] = pt_len[j] + pt2_len[j];
      if (tot[j] / 16 > max_blk)
        max_blk = tot[j] / 16;
    }
  for (size_t b = 0; b < max_blk; b++)
    for (int j = 0; j < 2; j++)
      if (b < tot[j] / 16)
        {
          size_t i = b * 16;
          __m128i m;
          if (i + 16 <= pt_len[j])
            m = _mm_loadu_si128 (
                (const __m128i *)(const void *)(pt[j] + i));
          else if (i >= pt_len[j])
            m = _mm_loadu_si128 (
                (const __m128i *)(const void *)(pt2[j] + (i - pt_len[j])));
          else
            {
              uint8_t blk[16];
              memcpy (blk, pt[j] + i, pt_len[j] - i);
              memcpy (blk + (pt_len[j] - i), pt2[j], 16 - (pt_len[j] - i));
              m = _mm_loadu_si128 ((const __m128i *)(const void *)blk);
            }
          __m128i o = _mm_xor_si128 (agh_ks (st[j]), m);
          if (i + 16 <= pt_len[j])
            _mm_storeu_si128 ((__m128i *)(void *)(ct[j] + i), o);
          else if (i >= pt_len[j])
            _mm_storeu_si128 ((__m128i *)(void *)(ct2[j] + (i - pt_len[j])),
                              o);
          else
            {
              uint8_t out[16];
              _mm_storeu_si128 ((__m128i *)(void *)out, o);
              memcpy (ct[j] + i, out, pt_len[j] - i);
              memcpy (ct2[j], out + (pt_len[j] - i), 16 - (pt_len[j] - i));
            }
          agh_upd (st[j], m);
        }
  for (int j = 0; j < 2; j++)
    if (tot[j] % 16)
      {
        size_t i = tot[j] - tot[j] % 16;
        size_t rem = tot[j] - i;
        uint8_t pad[16] = { 0 };
        if (i < pt_len[j])
          {
            size_t a = pt_len[j] - i;
            if (a > rem)
              a = rem;
            memcpy (pad, pt[j] + i, a);
            if (rem > a)
              memcpy (pad + a, pt2[j], rem - a);
          }
        else
          memcpy (pad, pt2[j] + (i - pt_len[j]), rem);
        __m128i m = _mm_loadu_si128 ((const __m128i *)(const void *)pad);
        uint8_t out[16];
        _mm_storeu_si128 ((__m128i *)(void *)out,
                          _mm_xor_si128 (agh_ks (st[j]), m));
        if (i < pt_len[j])
          {
            size_t a = pt_len[j] - i;
            if (a > rem)
              a = rem;
            memcpy (ct[j] + i, out, a);
            if (rem > a)
              memcpy (ct2[j], out + a, rem - a);
          }
        else
          memcpy (ct2[j] + (i - pt_len[j]), out, rem);
        agh_upd (st[j], m);
      }
  agh_mac2 (st, mac, ad_len, tot);
}

__attribute__ ((target ("aes"))) static void
agh_dec2_det (uint8_t *pt[2], const uint8_t *ct[2], const size_t ct_len[2],
              const uint8_t *mac[2], const uint8_t *ad[2],
              const size_t ad_len[2], const uint8_t *nonce[2],
              const uint8_t key[AG_KEY_SZ], int rc[2])
{
  __m128i st[2][6];
  agh_init2 (st, key, nonce);
  agh_absorb_ad2 (st, ad, ad_len);
  if (ct_len[0] == ct_len[1])
    {
      __m128i a0 = st[0][0], a1 = st[0][1], a2 = st[0][2], a3 = st[0][3],
              a4 = st[0][4], a5 = st[0][5];
      __m128i b0 = st[1][0], b1 = st[1][1], b2 = st[1][2], b3 = st[1][3],
              b4 = st[1][4], b5 = st[1][5];
      size_t len = ct_len[0];
      size_t i = 0;
      for (; i + 16 <= len; i += 16)
        {
          __m128i ca = _mm_loadu_si128 (
              (const __m128i *)(const void *)(ct[0] + i));
          __m128i cb = _mm_loadu_si128 (
              (const __m128i *)(const void *)(ct[1] + i));
          __m128i ma = _mm_xor_si128 (
              ca, _mm_xor_si128 (_mm_xor_si128 (_mm_xor_si128 (a5, a4), a1),
                                 _mm_and_si128 (a2, a3)));
          __m128i mb = _mm_xor_si128 (
              cb, _mm_xor_si128 (_mm_xor_si128 (_mm_xor_si128 (b5, b4), b1),
                                 _mm_and_si128 (b2, b3)));
          _mm_storeu_si128 ((__m128i *)(void *)(pt[0] + i), ma);
          _mm_storeu_si128 ((__m128i *)(void *)(pt[1] + i), mb);
          __m128i ta = a5, tb = b5;
          a5 = _mm_aesenc_si128 (a4, a5);
          b5 = _mm_aesenc_si128 (b4, b5);
          a4 = _mm_aesenc_si128 (a3, a4);
          b4 = _mm_aesenc_si128 (b3, b4);
          a3 = _mm_aesenc_si128 (a2, a3);
          b3 = _mm_aesenc_si128 (b2, b3);
          a2 = _mm_aesenc_si128 (a1, a2);
          b2 = _mm_aesenc_si128 (b1, b2);
          a1 = _mm_aesenc_si128 (a0, a1);
          b1 = _mm_aesenc_si128 (b0, b1);
          a0 = _mm_xor_si128 (_mm_aesenc_si128 (ta, a0), ma);
          b0 = _mm_xor_si128 (_mm_aesenc_si128 (tb, b0), mb);
        }
      st[0][0] = a0; st[0][1] = a1; st[0][2] = a2;
      st[0][3] = a3; st[0][4] = a4; st[0][5] = a5;
      st[1][0] = b0; st[1][1] = b1; st[1][2] = b2;
      st[1][3] = b3; st[1][4] = b4; st[1][5] = b5;
      for (int j = 0; j < 2; j++)
        if (len % 16)
          {
            uint8_t pad[16] = { 0 };
            memcpy (pad, ct[j] + i, len % 16);
            __m128i cb2
                = _mm_loadu_si128 ((const __m128i *)(const void *)pad);
            __m128i m = _mm_xor_si128 (cb2, agh_ks (st[j]));
            uint8_t out[16];
            _mm_storeu_si128 ((__m128i *)(void *)out, m);
            memcpy (pt[j] + i, out, len % 16);
            for (size_t t = len % 16; t < 16; t++)
              out[t] = 0;
            agh_upd (st[j],
                     _mm_loadu_si128 ((const __m128i *)(const void *)out));
          }
      uint8_t calc[2][AG_MAC_SZ];
      uint8_t *calc_ptr[2] = { calc[0], calc[1] };
      agh_mac2 (st, calc_ptr, ad_len, ct_len);
      for (int j = 0; j < 2; j++)
        {
          if (crypto_verify_16 (calc[j], mac[j]) != 0)
            {
              rc[j] = -1;
            }
          else
            rc[j] = 0;
        }
      return;
    }
  size_t max_blk = 0;
  for (int j = 0; j < 2; j++)
    if (ct_len[j] / 16 > max_blk)
      max_blk = ct_len[j] / 16;
  for (size_t b = 0; b < max_blk; b++)
    for (int j = 0; j < 2; j++)
      if (b < ct_len[j] / 16)
        {
          __m128i cb = _mm_loadu_si128 (
              (const __m128i *)(const void *)(ct[j] + b * 16));
          __m128i m = _mm_xor_si128 (cb, agh_ks (st[j]));
          _mm_storeu_si128 ((__m128i *)(void *)(pt[j] + b * 16), m);
          agh_upd (st[j], m);
        }
  for (int j = 0; j < 2; j++)
    if (ct_len[j] % 16)
      {
        size_t i = ct_len[j] - ct_len[j] % 16;
        uint8_t pad[16] = { 0 };
        memcpy (pad, ct[j] + i, ct_len[j] % 16);
        __m128i cb = _mm_loadu_si128 ((const __m128i *)(const void *)pad);
        __m128i m = _mm_xor_si128 (cb, agh_ks (st[j]));
        uint8_t out[16];
        _mm_storeu_si128 ((__m128i *)(void *)out, m);
        memcpy (pt[j] + i, out, ct_len[j] % 16);
        for (size_t t = ct_len[j] % 16; t < 16; t++)
          out[t] = 0;
        agh_upd (st[j], _mm_loadu_si128 ((const __m128i *)(const void *)out));
      }
  uint8_t calc[2][AG_MAC_SZ];
  uint8_t *calc_ptr[2] = { calc[0], calc[1] };
  agh_mac2 (st, calc_ptr, ad_len, ct_len);
  for (int j = 0; j < 2; j++)
    {
      if (crypto_verify_16 (calc[j], mac[j]) != 0)
        {
          rc[j] = -1;
        }
      else
        rc[j] = 0;
    }
}

__attribute__ ((target ("aes"))) static void
agh_enc4_det (uint8_t *ct[4], uint8_t *ct2[4], uint8_t *mac[4],
              const uint8_t *pt[4], const size_t pt_len[4],
              uint8_t *pt2[4], const size_t pt2_len[4],
              const uint8_t *ad[4], const size_t ad_len[4],
              const uint8_t *nonce[4], const uint8_t key[AG_KEY_SZ])
{
  agh_enc2_det (ct, ct2, mac, pt, pt_len, pt2, pt2_len, ad, ad_len, nonce,
                key);
  agh_enc2_det (ct + 2, ct2 + 2, mac + 2, pt + 2, pt_len + 2, pt2 + 2,
                pt2_len + 2, ad + 2, ad_len + 2, nonce + 2, key);
}

__attribute__ ((target ("aes"))) static void
agh_dec4_det (uint8_t *pt[4], const uint8_t *ct[4], const size_t ct_len[4],
              const uint8_t *mac[4], const uint8_t *ad[4],
              const size_t ad_len[4], const uint8_t *nonce[4],
              const uint8_t key[AG_KEY_SZ], int rc[4])
{
  agh_dec2_det (pt, ct, ct_len, mac, ad, ad_len, nonce, key, rc);
  agh_dec2_det (pt + 2, ct + 2, ct_len + 2, mac + 2, ad + 2, ad_len + 2,
                nonce + 2, key, rc + 2);
}
#endif

static void
ag_enc_det (uint8_t *ct, uint8_t mac[AG_MAC_SZ], const uint8_t *pt,
            size_t pt_len, const uint8_t *ad, size_t ad_len,
            const uint8_t nonce[AG_NONCE_SZ],
            const uint8_t key[AG_KEY_SZ])
{
#if defined(__x86_64__)
  if (ag_hw)
    {
      agh_enc_det (ct, mac, pt, pt_len, ad, ad_len, nonce, key);
      return;
    }
#elif defined(__aarch64__)
  if (ag_hw)
    {
      aegis256_encrypt_detached (ct, mac, AG_MAC_SZ, pt, pt_len, ad,
                                 ad_len, nonce, key);
      return;
    }
#endif
  ag_enc_soft (ct, mac, pt, pt_len, ad, ad_len, nonce, key);
}

static int
ag_dec_det (uint8_t *pt, const uint8_t *ct, size_t ct_len,
            const uint8_t mac[AG_MAC_SZ], const uint8_t *ad, size_t ad_len,
            const uint8_t nonce[AG_NONCE_SZ],
            const uint8_t key[AG_KEY_SZ])
{
#if defined(__x86_64__)
  if (ag_hw)
    return agh_dec_det (pt, ct, ct_len, mac, ad, ad_len, nonce, key);
#elif defined(__aarch64__)
  if (ag_hw)
    {
      aegis256_state st;
      uint8_t calc[AG_MAC_SZ];
      aegis256_state_init (&st, ad, ad_len, nonce, key);
      (void)aegis256_state_decrypt_update (&st, pt, ct, ct_len);
      aegis256_state_encrypt_final (&st, calc, AG_MAC_SZ);
      if (crypto_verify_16 (calc, mac) != 0)
        {
          return -1;
        }
      return 0;
    }
#endif
  return ag_dec_soft (pt, ct, ct_len, mac, ad, ad_len, nonce, key);
}

static void
ag_enc_det2 (uint8_t *ct, uint8_t *ct2, uint8_t mac[AG_MAC_SZ],
             const uint8_t *pt, size_t pt_len, uint8_t *pt2, size_t pt2_len,
             const uint8_t nonce[AG_NONCE_SZ],
             const uint8_t key[AG_KEY_SZ])
{
#if defined(__x86_64__)
  if (ag_hw)
    {
      agh_enc_det2 (ct, ct2, mac, pt, pt_len, pt2, pt2_len, nonce, key);
      return;
    }
#elif defined(__aarch64__)
  if (ag_hw)
    {
      aegis256_state st;
      aegis256_state_init (&st, NULL, 0, nonce, key);
      aegis256_state_encrypt_update (&st, ct, pt, pt_len);
      aegis256_state_encrypt_update (&st, ct2, pt2, pt2_len);
      aegis256_state_encrypt_final (&st, mac, AG_MAC_SZ);
      return;
    }
#endif
  ag_enc_soft2 (ct, ct2, mac, pt, pt_len, pt2, pt2_len, nonce, key);
}

static void
ag_enc4_det (uint8_t *ct[4], uint8_t *ct2[4], uint8_t *mac[4],
             const uint8_t *pt[4], const size_t pt_len[4], uint8_t *pt2[4],
             const size_t pt2_len[4], const uint8_t *ad[4],
             const size_t ad_len[4], const uint8_t *nonce[4],
             const uint8_t key[AG_KEY_SZ])
{
  if (ag_vaes_enc4)
    {
      ag_vaes_enc4 (ct, ct2, mac, pt, pt_len, pt2, pt2_len, ad, ad_len,
                    nonce, key);
      return;
    }
#if defined(__x86_64__)
  if (ag_hw)
    {
      agh_enc4_det (ct, ct2, mac, pt, pt_len, pt2, pt2_len, ad, ad_len,
                    nonce, key);
      return;
    }
#endif
#if defined(__aarch64__)
  if (ag_hw)
    {
      for (int j = 0; j < 4; j++)
        {
          aegis256_state st;
          aegis256_state_init (&st, ad[j], ad_len[j], nonce[j], key);
          aegis256_state_encrypt_update (&st, ct[j], pt[j], pt_len[j]);
          aegis256_state_encrypt_update (&st, ct2[j], pt2[j], pt2_len[j]);
          aegis256_state_encrypt_final (&st, mac[j], AG_MAC_SZ);
        }
      return;
    }
#endif
  ag_enc4_soft (ct, ct2, mac, pt, pt_len, pt2, pt2_len, ad, ad_len,
                nonce, key);
}

static void
ag_dec4_det (uint8_t *pt[4], const uint8_t *ct[4], const size_t ct_len[4],
             const uint8_t *mac[4], const uint8_t *ad[4],
             const size_t ad_len[4], const uint8_t *nonce[4],
             const uint8_t key[AG_KEY_SZ], int rc[4])
{
  if (ag_vaes_dec4)
    {
      ag_vaes_dec4 (pt, ct, ct_len, mac, ad, ad_len, nonce, key, rc);
      return;
    }
#if defined(__x86_64__)
  if (ag_hw)
    {
      agh_dec4_det (pt, ct, ct_len, mac, ad, ad_len, nonce, key, rc);
      return;
    }
#endif
#if defined(__aarch64__)
  if (ag_hw)
    {
      for (int j = 0; j < 4; j++)
        {
          aegis256_state st;
          uint8_t calc[AG_MAC_SZ];
          aegis256_state_init (&st, ad[j], ad_len[j], nonce[j], key);
          (void)aegis256_state_decrypt_update (&st, pt[j], ct[j], ct_len[j]);
          aegis256_state_encrypt_final (&st, calc, AG_MAC_SZ);
          if (crypto_verify_16 (calc, mac[j]) != 0)
            {
              rc[j] = -1;
            }
          else
            rc[j] = 0;
        }
      return;
    }
#endif
  ag_dec4_soft (pt, ct, ct_len, mac, ad, ad_len, nonce, key, rc);
}

static void
ag_nonce_wire (uint8_t ag_nonce[AG_NONCE_SZ],
               const uint8_t nonce[CRY_NONCE_WIRE_SZ])
{
  memcpy (ag_nonce, nonce, CRY_NONCE_WIRE_SZ);
  memset (ag_nonce + CRY_NONCE_WIRE_SZ, 0,
          AG_NONCE_SZ - CRY_NONCE_WIRE_SZ);
}

static void
ag_mac_wire (uint8_t ag_mac[AG_MAC_SZ], const uint8_t mac[CRY_MAC_SZ])
{
  memcpy (ag_mac, mac, CRY_MAC_SZ);
  memset (ag_mac + CRY_MAC_SZ, 0, AG_MAC_SZ - CRY_MAC_SZ);
}

static bool
cry_mac_ok (const uint8_t mac[6])
{
  return mac && MAC_IS_VAL (mac);
}

static CryPeer *
cry_peer_fnd_locked (Cry *s, const uint8_t mac[6])
{
  if (!s || !cry_mac_ok (mac))
    return NULL;
  for (uint32_t i = 0; i < s->peer_cnt; i++)
    {
      if (memcmp (s->peer_arr[i].mac, mac, 6) == 0)
        return &s->peer_arr[i];
    }
  return NULL;
}

static CryPeer *
cry_peer_fnd_rx_sid_locked (Cry *s, const uint8_t sid[CRY_NONCE_SID_SZ])
{
  if (!s || !sid)
    return NULL;
  for (uint32_t i = 0; i < s->peer_cnt; i++)
    {
      CryPeer *p = &s->peer_arr[i];
      if (p->ready && memcmp (p->rx_sid, sid, CRY_NONCE_SID_SZ) == 0)
        return p;
    }
  return NULL;
}

static CryPeer *
cry_peer_get_locked (Cry *s, const uint8_t mac[6])
{
  CryPeer *p = cry_peer_fnd_locked (s, mac);
  if (p)
    return p;
  if (!s || !cry_mac_ok (mac))
    return NULL;
  if (s->peer_cnt == s->peer_cap)
    {
      uint32_t new_cap = s->peer_cap ? s->peer_cap * 2U : 64U;
      CryPeer *new_arr = realloc (s->peer_arr, sizeof (*new_arr) * new_cap);
      if (!new_arr)
        return NULL;
      memset (new_arr + s->peer_cap, 0,
              sizeof (*new_arr) * (new_cap - s->peer_cap));
      s->peer_arr = new_arr;
      s->peer_cap = new_cap;
    }
  p = &s->peer_arr[s->peer_cnt++];
  memset (p, 0, sizeof (*p));
  memcpy (p->mac, mac, 6);
  return p;
}

static void
cry_enc_cnt_key (const uint8_t key[32], const uint8_t sid[CRY_NONCE_SID_SZ],
                 uint64_t cnt, const uint8_t *pt, size_t pt_len,
                 const uint8_t *ad, size_t ad_len,
                 uint8_t nonce[CRY_NONCE_WIRE_SZ], uint8_t mac[CRY_MAC_SZ],
                 uint8_t *ct)
{
  memcpy (nonce, sid, CRY_NONCE_SID_SZ);
  for (size_t i = 0; i < sizeof (cnt); i++)
    nonce[CRY_NONCE_SID_SZ + i] = (uint8_t)(cnt >> (56U - (i * 8U)));
  uint8_t ag_nonce[AG_NONCE_SZ], ag_mac[AG_MAC_SZ];
  ag_nonce_wire (ag_nonce, nonce);
  ag_enc_det (ct, ag_mac, pt, pt_len, ad, ad_len, ag_nonce, key);
  memcpy (mac, ag_mac, CRY_MAC_SZ);
}

int
cry_init (Cry *s, const uint8_t psk[32], bool auth_ibs)
{
  if (crypto_compat_init () < 0)
    return -1;
  ag_sbox_init ();
#if defined(__x86_64__)
  ag_hw = ag_cpuid_aesni ();
#elif defined(__aarch64__)
  ag_hw = (getauxval (AT_HWCAP) & HWCAP_AES) != 0;
  if (ag_hw)
    aegis256_pick_best_implementation ();
#endif
  ag_vaes_w = ag_vaes_init (&ag_vaes_enc4, &ag_vaes_dec4);
  int has_aesni = ag_hw ? 1 : 0;
  int has_pclmul = cpu_has_pclmul ();
  int has_avx = cpu_has_avx ();
  s->auth_ibs = auth_ibs;
  if (auth_ibs)
    randombytes_buf (s->key, sizeof (s->key));
  else
    memcpy (s->key, psk, sizeof (s->key));
  atomic_store_explicit (&s->cnt, 1, memory_order_relaxed);
  randombytes_buf (s->n_sid, CRY_NONCE_SID_SZ);
  randombytes_buf (s->kx_sk, CRY_KX_SEC_SZ);
  crypto_scalarmult_base (s->kx_pk, s->kx_sk);
  s->peer_arr = NULL;
  s->peer_cnt = 0;
  s->peer_cap = 0;
  pthread_mutex_init (&s->mtx, NULL);
  fprintf (stderr,
           "crypto: aead=aegis256 aesni=%d pclmul=%d avx=%d vaes=%d\n",
           has_aesni, has_pclmul, has_avx, ag_vaes_w);
  return 0;
}

void
cry_set_ibs (Cry *s, const uint8_t mpk[96], const uint8_t sk[48])
{
  if (!s || !mpk || !sk)
    return;
  s->auth_ibs = true;
  randombytes_buf (s->ibs_ckie_key, sizeof (s->ibs_ckie_key));
  memcpy (s->ibs_mpk, mpk, IBS_MPK_SZ);
  memcpy (s->ibs_sk, sk, IBS_SK_SZ);
  uint8_t seed[16 + IBS_MPK_SZ + IBS_SK_SZ];
  memcpy (seed, "nmesh-ibs-local", 16);
  memcpy (seed + 16U, mpk, IBS_MPK_SZ);
  memcpy (seed + 16U + IBS_MPK_SZ, sk, IBS_SK_SZ);
  crypto_generichash (s->key, sizeof (s->key), seed, sizeof (seed), NULL, 0);
  mem_zero (seed, sizeof (seed));
}

void
cry_free (Cry *s)
{
  if (!s)
    return;
  pthread_mutex_lock (&s->mtx);
  if (s->peer_arr)
    mem_zero (s->peer_arr, sizeof (*s->peer_arr) * s->peer_cap);
  free (s->peer_arr);
  s->peer_arr = NULL;
  s->peer_cnt = 0;
  s->peer_cap = 0;
  mem_zero (s->kx_sk, sizeof (s->kx_sk));
  mem_zero (s->key, sizeof (s->key));
  mem_zero (s->ibs_sk, sizeof (s->ibs_sk));
  mem_zero (s->n_sid, sizeof (s->n_sid));
  pthread_mutex_unlock (&s->mtx);
  pthread_mutex_destroy (&s->mtx);
}

uint64_t
cry_cnt_take (Cry *s, uint64_t n)
{
  return atomic_fetch_add_explicit (&s->cnt, n, memory_order_relaxed);
}

const uint8_t *
cry_kx_pub (Cry *s)
{
  return s ? s->kx_pk : NULL;
}

static uint64_t
cry_now_ms (void)
{
  struct timespec ts;
  clock_gettime (CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

void
cry_kx_rotate (Cry *s, uint64_t now_ms)
{
  if (!s)
    return;
  pthread_mutex_lock (&s->mtx);
  if (s->kx_rot_ms == 0)
    s->kx_rot_ms = now_ms;
  else if (now_ms >= s->kx_rot_ms + 120000ULL)
    {
      mem_zero (s->kx_sk, sizeof (s->kx_sk));
      randombytes_buf (s->kx_sk, CRY_KX_SEC_SZ);
      crypto_scalarmult_base (s->kx_pk, s->kx_sk);
      s->kx_rot_ms = now_ms;
    }
  pthread_mutex_unlock (&s->mtx);
}

bool
cry_peer_rekey (Cry *s, const uint8_t our_mac[6],
                const uint8_t peer_mac[6],
                const uint8_t peer_pk[CRY_KX_PUB_SZ])
{
  if (!s || !cry_mac_ok (our_mac) || !cry_mac_ok (peer_mac) || !peer_pk
      || memcmp (our_mac, peer_mac, 6) == 0)
    return false;
  uint8_t shared[crypto_scalarmult_BYTES];
  if (crypto_scalarmult (shared, s->kx_sk, peer_pk) != 0)
    return false;
  bool our_low = memcmp (our_mac, peer_mac, 6) < 0;
  const uint8_t *low_mac = our_low ? our_mac : peer_mac;
  const uint8_t *high_mac = our_low ? peer_mac : our_mac;
  const uint8_t *low_pk = our_low ? s->kx_pk : peer_pk;
  const uint8_t *high_pk = our_low ? peer_pk : s->kx_pk;
  uint8_t seed[1U + crypto_scalarmult_BYTES + 12U + 2U * CRY_KX_PUB_SZ];
  uint8_t low_to_high[32];
  uint8_t high_to_low[32];
  uint8_t low_to_high_sid[CRY_NONCE_SID_SZ];
  uint8_t high_to_low_sid[CRY_NONCE_SID_SZ];
  const uint8_t *kdf_key = s->auth_ibs ? NULL : s->key;
  size_t kdf_key_len = s->auth_ibs ? 0 : sizeof (s->key);
  seed[0] = CRY_KDF_DOM_KEY_L2H;
  memcpy (seed + 1U, shared, sizeof (shared));
  memcpy (seed + 1U + sizeof (shared), low_mac, 6);
  memcpy (seed + 1U + sizeof (shared) + 6U, high_mac, 6);
  memcpy (seed + 1U + sizeof (shared) + 12U, low_pk, CRY_KX_PUB_SZ);
  memcpy (seed + 1U + sizeof (shared) + 12U + CRY_KX_PUB_SZ, high_pk,
          CRY_KX_PUB_SZ);
  crypto_generichash (low_to_high, sizeof (low_to_high), seed, sizeof (seed),
                      kdf_key, kdf_key_len);
  seed[0] = CRY_KDF_DOM_KEY_H2L;
  crypto_generichash (high_to_low, sizeof (high_to_low), seed, sizeof (seed),
                      kdf_key, kdf_key_len);
  seed[0] = CRY_KDF_DOM_SID_L2H;
  crypto_generichash (low_to_high_sid, sizeof (low_to_high_sid), seed,
                      sizeof (seed), kdf_key, kdf_key_len);
  seed[0] = CRY_KDF_DOM_SID_H2L;
  crypto_generichash (high_to_low_sid, sizeof (high_to_low_sid), seed,
                      sizeof (seed), kdf_key, kdf_key_len);

  pthread_mutex_lock (&s->mtx);
  CryPeer *p = cry_peer_get_locked (s, peer_mac);
  if (p)
    {
      const uint8_t *new_rx_sid
          = our_low ? high_to_low_sid : low_to_high_sid;
      if (p->ready
          && memcmp (p->rx_sid, new_rx_sid, CRY_NONCE_SID_SZ) != 0)
        {
          memcpy (p->prev_rx_key, p->rx_key, sizeof (p->prev_rx_key));
          memcpy (p->prev_rx_sid, p->rx_sid, sizeof (p->prev_rx_sid));
          p->prev_rx_exp_ms = cry_now_ms () + 180000ULL;
        }
      memcpy (p->peer_pk, peer_pk, CRY_KX_PUB_SZ);
      if (our_low)
        {
          memcpy (p->tx_key, low_to_high, 32);
          memcpy (p->rx_key, high_to_low, 32);
          memcpy (p->tx_sid, low_to_high_sid, sizeof (p->tx_sid));
          memcpy (p->rx_sid, high_to_low_sid, sizeof (p->rx_sid));
        }
      else
        {
          memcpy (p->tx_key, high_to_low, 32);
          memcpy (p->rx_key, low_to_high, 32);
          memcpy (p->tx_sid, high_to_low_sid, sizeof (p->tx_sid));
          memcpy (p->rx_sid, low_to_high_sid, sizeof (p->rx_sid));
        }
      p->ready = true;
    }
  pthread_mutex_unlock (&s->mtx);

  mem_zero (shared, sizeof (shared));
  mem_zero (seed, sizeof (seed));
  mem_zero (low_to_high, sizeof (low_to_high));
  mem_zero (high_to_low, sizeof (high_to_low));
  mem_zero (low_to_high_sid, sizeof (low_to_high_sid));
  mem_zero (high_to_low_sid, sizeof (high_to_low_sid));
  return p != NULL;
}

bool
cry_rx_sid_known (Cry *s, const uint8_t sid[CRY_NONCE_SID_SZ])
{
  if (!s || !sid)
    return false;
  pthread_mutex_lock (&s->mtx);
  bool ok = cry_peer_fnd_rx_sid_locked (s, sid) != NULL;
  if (!ok)
    {
      uint64_t now = cry_now_ms ();
      for (uint32_t i = 0; i < s->peer_cnt; i++)
        if (s->peer_arr[i].ready && now < s->peer_arr[i].prev_rx_exp_ms
            && memcmp (s->peer_arr[i].prev_rx_sid, sid,
                       CRY_NONCE_SID_SZ)
                   == 0)
          {
            ok = true;
            break;
          }
    }
  pthread_mutex_unlock (&s->mtx);
  return ok;
}

bool
cry_tx_key_get (Cry *s, const uint8_t dst_mac[6], CryKey *out)
{
  if (!out)
    return false;
  memset (out, 0, sizeof (*out));
  if (!s || !cry_mac_ok (dst_mac))
    return false;
  pthread_mutex_lock (&s->mtx);
  CryPeer *p = cry_peer_fnd_locked (s, dst_mac);
  if (p && p->ready)
    {
      memcpy (out->mac, p->mac, 6);
      memcpy (out->key, p->tx_key, sizeof (out->key));
      memcpy (out->sid, p->tx_sid, sizeof (out->sid));
      out->is_val = true;
    }
  pthread_mutex_unlock (&s->mtx);
  return out->is_val;
}

bool
cry_rx_key_get (Cry *s, const uint8_t src_mac[6],
                const uint8_t nonce[CRY_NONCE_WIRE_SZ], CryKey *out)
{
  if (!out)
    return false;
  memset (out, 0, sizeof (*out));
  if (!s || !nonce)
    return false;
  pthread_mutex_lock (&s->mtx);
  CryPeer *p = cry_peer_fnd_rx_sid_locked (s, nonce);
  if (!p && cry_mac_ok (src_mac))
    {
      p = cry_peer_fnd_locked (s, src_mac);
      if (p && memcmp (p->rx_sid, nonce, CRY_NONCE_SID_SZ) != 0)
        p = NULL;
    }
  if (p && p->ready)
    {
      memcpy (out->mac, p->mac, 6);
      memcpy (out->key, p->rx_key, sizeof (out->key));
      memcpy (out->sid, p->rx_sid, sizeof (out->sid));
      out->is_val = true;
    }
  if (!out->is_val)
    {
      uint64_t now = cry_now_ms ();
      for (uint32_t i = 0; i < s->peer_cnt; i++)
        {
          CryPeer *q = &s->peer_arr[i];
          if (q->ready && now < q->prev_rx_exp_ms
              && memcmp (q->prev_rx_sid, nonce, CRY_NONCE_SID_SZ) == 0)
            {
              memcpy (out->mac, q->mac, 6);
              memcpy (out->key, q->prev_rx_key, sizeof (out->key));
              memcpy (out->sid, q->prev_rx_sid, sizeof (out->sid));
              out->is_val = true;
              break;
            }
        }
    }
  pthread_mutex_unlock (&s->mtx);
  return out->is_val;
}

void
cry_key_clr (CryKey *k)
{
  if (k)
    mem_zero (k, sizeof (*k));
}

int
cry_key_enc_cnt (const CryKey *k, uint64_t cnt, const uint8_t *pt,
                 size_t pt_len, const uint8_t *ad, size_t ad_len,
                 uint8_t nonce[CRY_NONCE_WIRE_SZ],
                 uint8_t mac[CRY_MAC_SZ], uint8_t *ct)
{
  if (!k || !k->is_val)
    return -1;
  cry_enc_cnt_key (k->key, k->sid, cnt, pt, pt_len, ad, ad_len, nonce, mac,
                   ct);
  return 0;
}

int
cry_key_enc_cnt2 (const CryKey *k, uint64_t cnt, const uint8_t *pt,
                  size_t pt_len, uint8_t *pt2, size_t pt2_len,
                  uint8_t nonce[CRY_NONCE_WIRE_SZ],
                  uint8_t mac[CRY_MAC_SZ], uint8_t *ct)
{
  if (!k || !k->is_val)
    return -1;
  memcpy (nonce, k->sid, CRY_NONCE_SID_SZ);
  for (size_t i = 0; i < sizeof (cnt); i++)
    nonce[CRY_NONCE_SID_SZ + i] = (uint8_t)(cnt >> (56U - (i * 8U)));
  uint8_t ag_nonce[AG_NONCE_SZ], ag_mac[AG_MAC_SZ];
  ag_nonce_wire (ag_nonce, nonce);
  ag_enc_det2 (ct, pt2, ag_mac, pt, pt_len, pt2, pt2_len, ag_nonce, k->key);
  memcpy (mac, ag_mac, CRY_MAC_SZ);
  return 0;
}

int
cry_key_dec (const CryKey *k, const uint8_t *ct, size_t ct_len,
             const uint8_t *ad, size_t ad_len,
             const uint8_t nonce[CRY_NONCE_WIRE_SZ],
             const uint8_t mac[CRY_MAC_SZ], uint8_t *pt)
{
  if (!k || !k->is_val || !nonce
      || memcmp (k->sid, nonce, CRY_NONCE_SID_SZ) != 0)
    return -1;
  uint8_t ag_nonce[AG_NONCE_SZ], ag_mac[AG_MAC_SZ];
  ag_nonce_wire (ag_nonce, nonce);
  ag_mac_wire (ag_mac, mac);
  return ag_dec_det (pt, ct, ct_len, ag_mac, ad, ad_len, ag_nonce, k->key);
}

int
cry_key_enc_cnt4 (const CryKey *k, CryEncItm itm[4])
{
  if (!k || !k->is_val)
    return -1;
  uint8_t *ct[4], *ct2[4], *mac[4];
  const uint8_t *pt[4], *ad[4], *nonce[4];
  uint8_t ag_nonce_buf[4][AG_NONCE_SZ], ag_mac_buf[4][AG_MAC_SZ];
  uint8_t *pt2[4];
  size_t pt_len[4], pt2_len[4], ad_len[4];
  for (int j = 0; j < 4; j++)
    {
      memcpy (itm[j].nonce, k->sid, CRY_NONCE_SID_SZ);
      for (size_t i = 0; i < sizeof (itm[j].cnt); i++)
        itm[j].nonce[CRY_NONCE_SID_SZ + i]
            = (uint8_t)(itm[j].cnt >> (56U - (i * 8U)));
      ct[j] = itm[j].ct;
      ct2[j] = itm[j].ct2;
      mac[j] = ag_mac_buf[j];
      pt[j] = itm[j].pt;
      pt_len[j] = itm[j].pt_len;
      pt2[j] = (uint8_t *)itm[j].pt2;
      pt2_len[j] = itm[j].pt2_len;
      ad[j] = itm[j].ad;
      ad_len[j] = itm[j].ad_len;
      ag_nonce_wire (ag_nonce_buf[j], itm[j].nonce);
      nonce[j] = ag_nonce_buf[j];
    }
  ag_enc4_det (ct, ct2, mac, pt, pt_len, pt2, pt2_len, ad, ad_len, nonce,
               k->key);
  for (int j = 0; j < 4; j++)
    memcpy (itm[j].mac, ag_mac_buf[j], CRY_MAC_SZ);
  return 0;
}

void
cry_key_dec4 (const CryKey *k, CryDecItm itm[4])
{
  uint8_t *pt[4];
  const uint8_t *ct[4], *mac[4], *ad[4], *nonce[4];
  uint8_t ag_nonce_buf[4][AG_NONCE_SZ], ag_mac_buf[4][AG_MAC_SZ];
  size_t ct_len[4], ad_len[4];
  int rc[4];
  for (int j = 0; j < 4; j++)
    {
      itm[j].rc = -1;
      pt[j] = itm[j].pt;
      ct[j] = itm[j].ct;
      ct_len[j] = itm[j].ct_len;
      mac[j] = itm[j].mac;
      ad[j] = itm[j].ad;
      ad_len[j] = itm[j].ad_len;
      nonce[j] = itm[j].nonce;
    }
  if (!k || !k->is_val)
    return;
  int src = -1;
  bool val[4];
  for (int j = 0; j < 4; j++)
    {
      val[j] = nonce[j]
               && memcmp (k->sid, nonce[j], CRY_NONCE_SID_SZ) == 0;
      if (val[j] && src < 0)
        src = j;
    }
  if (src < 0)
    return;
  uint8_t dummy_pt = 0;
  static const uint8_t dummy_mac[AG_MAC_SZ] = { 0 };
  for (int j = 0; j < 4; j++)
    if (!val[j])
      {
        pt[j] = &dummy_pt;
        ct[j] = &dummy_pt;
        ct_len[j] = 0;
        mac[j] = dummy_mac;
        ad[j] = NULL;
        ad_len[j] = 0;
        nonce[j] = nonce[src];
      }
  for (int j = 0; j < 4; j++)
    if (val[j])
      {
        ag_nonce_wire (ag_nonce_buf[j], nonce[j]);
        ag_mac_wire (ag_mac_buf[j], mac[j]);
        nonce[j] = ag_nonce_buf[j];
        mac[j] = ag_mac_buf[j];
      }
    else
      nonce[j] = ag_nonce_buf[src];
  ag_dec4_det (pt, ct, ct_len, mac, ad, ad_len, nonce, k->key, rc);
  for (int j = 0; j < 4; j++)
    if (val[j])
      itm[j].rc = rc[j];
}

void
cry_peer_drop (Cry *s, const uint8_t peer_mac[6])
{
  if (!s || !cry_mac_ok (peer_mac))
    return;
  pthread_mutex_lock (&s->mtx);
  for (uint32_t i = 0; i < s->peer_cnt; i++)
    {
      if (memcmp (s->peer_arr[i].mac, peer_mac, 6) != 0)
        continue;
      mem_zero (&s->peer_arr[i], sizeof (CryPeer));
      if (i + 1 < s->peer_cnt)
        s->peer_arr[i] = s->peer_arr[s->peer_cnt - 1];
      s->peer_cnt--;
      break;
    }
  pthread_mutex_unlock (&s->mtx);
}

void
cry_enc_cnt (const Cry *s, uint64_t cnt, const uint8_t *pt, size_t pt_len,
             const uint8_t *ad, size_t ad_len,
             uint8_t nonce[CRY_NONCE_WIRE_SZ], uint8_t mac[CRY_MAC_SZ],
             uint8_t *ct)
{
  cry_enc_cnt_key (s->key, s->n_sid, cnt, pt, pt_len, ad, ad_len, nonce, mac,
                   ct);
}

int
cry_enc_cnt_to (Cry *s, const uint8_t dst_mac[6], uint64_t cnt,
                const uint8_t *pt, size_t pt_len, const uint8_t *ad,
                size_t ad_len, uint8_t nonce[CRY_NONCE_WIRE_SZ],
                uint8_t mac[CRY_MAC_SZ], uint8_t *ct)
{
  CryKey k;
  if (!cry_tx_key_get (s, dst_mac, &k))
    return -1;
  int rc = cry_key_enc_cnt (&k, cnt, pt, pt_len, ad, ad_len, nonce, mac, ct);
  cry_key_clr (&k);
  return rc;
}

void
cry_enc (Cry *s, const uint8_t *pt, size_t pt_len, const uint8_t *ad,
         size_t ad_len, uint8_t nonce[CRY_NONCE_WIRE_SZ],
         uint8_t mac[CRY_MAC_SZ], uint8_t *ct)
{
  cry_enc_cnt (s, cry_cnt_take (s, 1), pt, pt_len, ad, ad_len, nonce, mac,
               ct);
}

int
cry_enc_to (Cry *s, const uint8_t dst_mac[6], const uint8_t *pt,
            size_t pt_len, const uint8_t *ad, size_t ad_len,
            uint8_t nonce[CRY_NONCE_WIRE_SZ], uint8_t mac[CRY_MAC_SZ],
            uint8_t *ct)
{
  return cry_enc_cnt_to (s, dst_mac, cry_cnt_take (s, 1), pt, pt_len, ad,
                         ad_len, nonce, mac, ct);
}

int
cry_dec (Cry *s, const uint8_t *ct, size_t ct_len, const uint8_t *ad,
         size_t ad_len, const uint8_t nonce[CRY_NONCE_WIRE_SZ],
         const uint8_t mac[CRY_MAC_SZ], uint8_t *pt)
{
  uint8_t ag_nonce[AG_NONCE_SZ], ag_mac[AG_MAC_SZ];
  ag_nonce_wire (ag_nonce, nonce);
  ag_mac_wire (ag_mac, mac);
  return ag_dec_det (pt, ct, ct_len, ag_mac, ad, ad_len, ag_nonce, s->key);
}

int
cry_dec_from (Cry *s, const uint8_t src_mac[6], const uint8_t *ct,
              size_t ct_len, const uint8_t *ad, size_t ad_len,
              const uint8_t nonce[CRY_NONCE_WIRE_SZ],
              const uint8_t mac[CRY_MAC_SZ], uint8_t *pt,
              uint8_t matched_mac[6], bool *sid_hit)
{
  if (matched_mac)
    memset (matched_mac, 0, 6);
  if (sid_hit)
    *sid_hit = false;
  CryKey k;
  if (!cry_rx_key_get (s, src_mac, nonce, &k))
    return -1;
  if (sid_hit)
    *sid_hit = true;
  int rc = cry_key_dec (&k, ct, ct_len, ad, ad_len, nonce, mac, pt);
  if (rc == 0 && matched_mac)
    memcpy (matched_mac, k.mac, 6);
  cry_key_clr (&k);
  return rc;
}
