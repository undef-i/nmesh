#include "agvaes.h"
#include <string.h>

#if defined(__x86_64__)
#include <cpuid.h>
#include <immintrin.h>
#include "compat.h"

#define AGV_MAC_SZ 32
#define AGV_T256 __attribute__ ((target ("avx2,vaes,aes")))
#define AGV_T512 __attribute__ ((target ("avx512f,avx512vl,vaes,aes")))

typedef __m256i agv256_mask_t;
typedef __mmask16 agv512_mask_t;

AGV_T256 static inline __m256i
agv256_aesenc (__m256i a, __m256i b)
{
  return _mm256_aesenc_epi128 (a, b);
}

AGV_T256 static inline __m256i
agv256_xor (__m256i a, __m256i b)
{
  return _mm256_xor_si256 (a, b);
}

AGV_T256 static inline __m256i
agv256_and (__m256i a, __m256i b)
{
  return _mm256_and_si256 (a, b);
}

AGV_T256 static inline __m256i
agv256_bcast (__m128i a)
{
  return _mm256_broadcastsi128_si256 (a);
}

AGV_T256 static inline __m256i
agv256_gather (const __m128i p[2])
{
  return _mm256_inserti128_si256 (_mm256_castsi128_si256 (p[0]), p[1], 1);
}

AGV_T256 static inline void
agv256_scatter (__m256i v, __m128i p[2])
{
  p[0] = _mm256_castsi256_si128 (v);
  p[1] = _mm256_extracti128_si256 (v, 1);
}

AGV_T256 static inline agv256_mask_t
agv256_mask (int active)
{
  int32_t v[8];
  for (int i = 0; i < 8; i++)
    v[i] = ((active >> (i / 4)) & 1) ? -1 : 0;
  return _mm256_loadu_si256 ((const __m256i *)(const void *)v);
}

AGV_T256 static inline __m256i
agv256_blend (__m256i old_v, __m256i new_v, agv256_mask_t m)
{
  return _mm256_blendv_epi8 (old_v, new_v, m);
}

AGV_T512 static inline __m512i
agv512_aesenc (__m512i a, __m512i b)
{
  return _mm512_aesenc_epi128 (a, b);
}

AGV_T512 static inline __m512i
agv512_xor (__m512i a, __m512i b)
{
  return _mm512_xor_si512 (a, b);
}

AGV_T512 static inline __m512i
agv512_and (__m512i a, __m512i b)
{
  return _mm512_and_si512 (a, b);
}

AGV_T512 static inline __m512i
agv512_bcast (__m128i a)
{
  return _mm512_broadcast_i32x4 (a);
}

AGV_T512 static inline __m512i
agv512_gather (const __m128i p[4])
{
  __m512i v = _mm512_castsi128_si512 (p[0]);
  v = _mm512_inserti32x4 (v, p[1], 1);
  v = _mm512_inserti32x4 (v, p[2], 2);
  v = _mm512_inserti32x4 (v, p[3], 3);
  return v;
}

AGV_T512 static inline void
agv512_scatter (__m512i v, __m128i p[4])
{
  p[0] = _mm512_castsi512_si128 (v);
  p[1] = _mm512_extracti32x4_epi32 (v, 1);
  p[2] = _mm512_extracti32x4_epi32 (v, 2);
  p[3] = _mm512_extracti32x4_epi32 (v, 3);
}

static inline agv512_mask_t
agv512_mask (int active)
{
  static const uint16_t tbl[16]
      = { 0x0000, 0x000f, 0x00f0, 0x00ff, 0x0f00, 0x0f0f, 0x0ff0, 0x0fff,
          0xf000, 0xf00f, 0xf0f0, 0xf0ff, 0xff00, 0xff0f, 0xfff0, 0xffff };
  return (agv512_mask_t)tbl[active & 15];
}

AGV_T512 static inline __m512i
agv512_blend (__m512i old_v, __m512i new_v, agv512_mask_t m)
{
  return _mm512_mask_blend_epi32 (m, old_v, new_v);
}

#define AGV_DEF(PFX, VEC, LANES, TARGET)                                      \
  TARGET static inline void PFX##_upd (VEC st[6], VEC d)                      \
  {                                                                           \
    VEC tmp = st[5];                                                          \
    st[5] = PFX##_aesenc (st[4], st[5]);                                      \
    st[4] = PFX##_aesenc (st[3], st[4]);                                      \
    st[3] = PFX##_aesenc (st[2], st[3]);                                      \
    st[2] = PFX##_aesenc (st[1], st[2]);                                      \
    st[1] = PFX##_aesenc (st[0], st[1]);                                      \
    st[0] = PFX##_xor (PFX##_aesenc (tmp, st[0]), d);                         \
  }                                                                           \
                                                                              \
  TARGET static inline void PFX##_upd_m (VEC st[6], VEC d, int active)        \
  {                                                                           \
    if (active == (1 << LANES) - 1)                                           \
      {                                                                       \
        PFX##_upd (st, d);                                                    \
        return;                                                               \
      }                                                                       \
    VEC old_st[6];                                                            \
    for (int i = 0; i < 6; i++)                                               \
      old_st[i] = st[i];                                                      \
    PFX##_upd (st, d);                                                        \
    PFX##_mask_t m = PFX##_mask (active);                                     \
    for (int i = 0; i < 6; i++)                                               \
      st[i] = PFX##_blend (old_st[i], st[i], m);                              \
  }                                                                           \
                                                                              \
  TARGET static inline VEC PFX##_ks (const VEC st[6])                         \
  {                                                                           \
    return PFX##_xor (PFX##_xor (PFX##_xor (st[5], st[4]), st[1]),            \
                      PFX##_and (st[2], st[3]));                              \
  }                                                                           \
                                                                              \
  TARGET static void PFX##_init (VEC st[6], const uint8_t key[32],            \
                                 const uint8_t *nonce[])                      \
  {                                                                           \
    static const uint8_t c0_[16] = { 0x00, 0x01, 0x01, 0x02, 0x03, 0x05,      \
                                     0x08, 0x0d, 0x15, 0x22, 0x37, 0x59,      \
                                     0x90, 0xe9, 0x79, 0x62 };                \
    static const uint8_t c1_[16] = { 0xdb, 0x3d, 0x18, 0x55, 0x6d, 0xc2,      \
                                     0x2f, 0xf1, 0x20, 0x11, 0x31, 0x42,      \
                                     0x73, 0xb5, 0x28, 0xdd };                \
    __m128i c0 = _mm_loadu_si128 ((const __m128i *)(const void *)c0_);        \
    __m128i c1 = _mm_loadu_si128 ((const __m128i *)(const void *)c1_);        \
    __m128i k0 = _mm_loadu_si128 ((const __m128i *)(const void *)key);        \
    __m128i k1                                                                \
        = _mm_loadu_si128 ((const __m128i *)(const void *)(key + 16));        \
    __m128i n0p[LANES], n1p[LANES];                                           \
    for (int j = 0; j < LANES; j++)                                           \
      {                                                                       \
        n0p[j] = _mm_loadu_si128 ((const __m128i *)(const void *)nonce[j]);   \
        n1p[j] = _mm_loadu_si128 (                                            \
            (const __m128i *)(const void *)(nonce[j] + 16));                  \
      }                                                                       \
    VEC d[4];                                                                 \
    d[0] = PFX##_bcast (k0);                                                  \
    d[1] = PFX##_bcast (k1);                                                  \
    d[2] = PFX##_xor (d[0], PFX##_gather (n0p));                             \
    d[3] = PFX##_xor (d[1], PFX##_gather (n1p));                             \
    st[0] = d[2];                                                             \
    st[1] = d[3];                                                             \
    st[2] = PFX##_bcast (c1);                                                 \
    st[3] = PFX##_bcast (c0);                                                 \
    st[4] = PFX##_xor (d[0], st[3]);                                          \
    st[5] = PFX##_xor (d[1], st[2]);                                          \
    for (int i = 0; i < 16; i++)                                             \
      PFX##_upd (st, d[i & 3]);                                               \
  }                                                                           \
                                                                              \
  TARGET static void PFX##_absorb (VEC st[6], const uint8_t *ad[],            \
                                   const size_t ad_len[])                     \
  {                                                                           \
    size_t max_blk = 0;                                                       \
    for (int j = 0; j < LANES; j++)                                           \
      if ((ad_len[j] + 15) / 16 > max_blk)                                    \
        max_blk = (ad_len[j] + 15) / 16;                                      \
    for (size_t b = 0; b < max_blk; b++)                                     \
      {                                                                       \
        __m128i p[LANES];                                                     \
        int active = 0;                                                       \
        for (int j = 0; j < LANES; j++)                                       \
          {                                                                   \
            size_t i = b * 16;                                                \
            if (i + 16 <= ad_len[j])                                          \
              {                                                               \
                p[j] = _mm_loadu_si128 (                                      \
                    (const __m128i *)(const void *)(ad[j] + i));              \
                active |= 1 << j;                                             \
              }                                                               \
            else if (i < ad_len[j])                                           \
              {                                                               \
                uint8_t pad[16] = { 0 };                                      \
                memcpy (pad, ad[j] + i, ad_len[j] - i);                      \
                p[j] = _mm_loadu_si128 ((const __m128i *)(const void *)pad);  \
                active |= 1 << j;                                             \
              }                                                               \
            else                                                              \
              p[j] = _mm_setzero_si128 ();                                    \
          }                                                                   \
        PFX##_upd_m (st, PFX##_gather (p), active);                            \
      }                                                                       \
  }                                                                           \
                                                                              \
  TARGET static void PFX##_mac (VEC st[6], uint8_t *mac[],                    \
                                const size_t ad_len[],                        \
                                const size_t m_len[])                         \
  {                                                                           \
    __m128i tp[LANES];                                                        \
    for (int j = 0; j < LANES; j++)                                           \
      tp[j] = _mm_set_epi64x ((long long)(m_len[j] << 3),                     \
                              (long long)(ad_len[j] << 3));                   \
    VEC tmp = PFX##_xor (PFX##_gather (tp), st[3]);                           \
    for (int i = 0; i < 7; i++)                                              \
      PFX##_upd (st, tmp);                                                    \
    __m128i p[LANES];                                                         \
    PFX##_scatter (PFX##_xor (PFX##_xor (st[2], st[1]), st[0]), p);           \
    for (int j = 0; j < LANES; j++)                                           \
      _mm_storeu_si128 ((__m128i *)(void *)mac[j], p[j]);                     \
    PFX##_scatter (PFX##_xor (PFX##_xor (st[5], st[4]), st[3]), p);           \
    for (int j = 0; j < LANES; j++)                                           \
      _mm_storeu_si128 ((__m128i *)(void *)(mac[j] + 16), p[j]);              \
  }                                                                           \
                                                                              \
  TARGET static void PFX##_enc (uint8_t *ct[], uint8_t *ct2[],                \
                                uint8_t *mac[], const uint8_t *pt[],          \
                                const size_t pt_len[], uint8_t *pt2[],        \
                                const size_t pt2_len[], const uint8_t *ad[],  \
                                const size_t ad_len[],                        \
                                const uint8_t *nonce[],                       \
                                const uint8_t key[32])                        \
  {                                                                           \
    VEC st[6];                                                                \
    PFX##_init (st, key, nonce);                                              \
    PFX##_absorb (st, ad, ad_len);                                            \
    size_t tot[LANES];                                                        \
    size_t max_blk = 0;                                                       \
    for (int j = 0; j < LANES; j++)                                           \
      {                                                                       \
        tot[j] = pt_len[j] + pt2_len[j];                                      \
        if (tot[j] / 16 > max_blk)                                            \
          max_blk = tot[j] / 16;                                              \
      }                                                                       \
    size_t fast_blk = max_blk;                                                \
    for (int j = 0; j < LANES; j++)                                           \
      if (pt_len[j] / 16 < fast_blk)                                          \
        fast_blk = pt_len[j] / 16;                                            \
    for (size_t b = 0; b < fast_blk; b++)                                     \
      {                                                                       \
        __m128i p[LANES];                                                     \
        for (int j = 0; j < LANES; j++)                                       \
          p[j] = _mm_loadu_si128 (                                            \
              (const __m128i *)(const void *)(pt[j] + b * 16));               \
        VEC m = PFX##_gather (p);                                             \
        __m128i op[LANES];                                                    \
        PFX##_scatter (PFX##_xor (PFX##_ks (st), m), op);                     \
        for (int j = 0; j < LANES; j++)                                       \
          _mm_storeu_si128 ((__m128i *)(void *)(ct[j] + b * 16), op[j]);      \
        PFX##_upd (st, m);                                                    \
      }                                                                       \
    for (size_t b = fast_blk; b < max_blk; b++)                               \
      {                                                                       \
        __m128i p[LANES];                                                     \
        int active = 0;                                                       \
        for (int j = 0; j < LANES; j++)                                       \
          {                                                                   \
            if (b >= tot[j] / 16)                                             \
              {                                                               \
                p[j] = _mm_setzero_si128 ();                                  \
                continue;                                                     \
              }                                                               \
            active |= 1 << j;                                                 \
            size_t i = b * 16;                                                \
            if (i + 16 <= pt_len[j])                                          \
              p[j] = _mm_loadu_si128 (                                        \
                  (const __m128i *)(const void *)(pt[j] + i));                \
            else if (i >= pt_len[j])                                          \
              p[j] = _mm_loadu_si128 (                                        \
                  (const __m128i *)(const void *)(pt2[j] + (i - pt_len[j]))); \
            else                                                              \
              {                                                               \
                uint8_t blk[16];                                              \
                memcpy (blk, pt[j] + i, pt_len[j] - i);                      \
                memcpy (blk + (pt_len[j] - i), pt2[j],                       \
                        16 - (pt_len[j] - i));                                \
                p[j] = _mm_loadu_si128 ((const __m128i *)(const void *)blk);  \
              }                                                               \
          }                                                                   \
        VEC m = PFX##_gather (p);                                             \
        __m128i op[LANES];                                                    \
        PFX##_scatter (PFX##_xor (PFX##_ks (st), m), op);                     \
        for (int j = 0; j < LANES; j++)                                       \
          {                                                                   \
            if (!(active & (1 << j)))                                         \
              continue;                                                       \
            size_t i = b * 16;                                                \
            if (i + 16 <= pt_len[j])                                          \
              _mm_storeu_si128 ((__m128i *)(void *)(ct[j] + i), op[j]);       \
            else if (i >= pt_len[j])                                          \
              _mm_storeu_si128 (                                              \
                  (__m128i *)(void *)(ct2[j] + (i - pt_len[j])), op[j]);      \
            else                                                              \
              {                                                               \
                uint8_t out[16];                                              \
                _mm_storeu_si128 ((__m128i *)(void *)out, op[j]);             \
                memcpy (ct[j] + i, out, pt_len[j] - i);                      \
                memcpy (ct2[j], out + (pt_len[j] - i),                       \
                        16 - (pt_len[j] - i));                                \
              }                                                               \
          }                                                                   \
        PFX##_upd_m (st, m, active);                                          \
      }                                                                       \
    {                                                                         \
      __m128i p[LANES];                                                       \
      int active = 0;                                                         \
      for (int j = 0; j < LANES; j++)                                         \
        {                                                                     \
          if (!(tot[j] % 16))                                                 \
            {                                                                 \
              p[j] = _mm_setzero_si128 ();                                    \
              continue;                                                       \
            }                                                                 \
          active |= 1 << j;                                                   \
          size_t i = tot[j] - tot[j] % 16;                                    \
          size_t rem = tot[j] - i;                                            \
          uint8_t pad[16] = { 0 };                                            \
          if (i < pt_len[j])                                                  \
            {                                                                 \
              size_t a = pt_len[j] - i;                                       \
              if (a > rem)                                                    \
                a = rem;                                                      \
              memcpy (pad, pt[j] + i, a);                                     \
              if (rem > a)                                                    \
                memcpy (pad + a, pt2[j], rem - a);                            \
            }                                                                 \
          else                                                                \
            memcpy (pad, pt2[j] + (i - pt_len[j]), rem);                     \
          p[j] = _mm_loadu_si128 ((const __m128i *)(const void *)pad);        \
        }                                                                     \
      if (active)                                                             \
        {                                                                     \
          VEC m = PFX##_gather (p);                                           \
          __m128i op[LANES];                                                  \
          PFX##_scatter (PFX##_xor (PFX##_ks (st), m), op);                   \
          for (int j = 0; j < LANES; j++)                                     \
            {                                                                 \
              if (!(active & (1 << j)))                                       \
                continue;                                                     \
              size_t i = tot[j] - tot[j] % 16;                                \
              size_t rem = tot[j] - i;                                        \
              uint8_t out[16];                                                \
              _mm_storeu_si128 ((__m128i *)(void *)out, op[j]);               \
              if (i < pt_len[j])                                              \
                {                                                               \
                  size_t a = pt_len[j] - i;                                   \
                  if (a > rem)                                                \
                    a = rem;                                                  \
                  memcpy (ct[j] + i, out, a);                                 \
                  if (rem > a)                                                \
                    memcpy (ct2[j], out + a, rem - a);                        \
                }                                                             \
              else                                                            \
                memcpy (ct2[j] + (i - pt_len[j]), out, rem);                 \
            }                                                                 \
          PFX##_upd_m (st, m, active);                                        \
        }                                                                     \
    }                                                                         \
    PFX##_mac (st, mac, ad_len, tot);                                         \
  }                                                                           \
                                                                              \
  TARGET static void PFX##_dec (uint8_t *pt[], const uint8_t *ct[],           \
                                const size_t ct_len[],                        \
                                const uint8_t *mac[], const uint8_t *ad[],    \
                                const size_t ad_len[],                        \
                                const uint8_t *nonce[],                       \
                                const uint8_t key[32], int rc[])              \
  {                                                                           \
    VEC st[6];                                                                \
    PFX##_init (st, key, nonce);                                              \
    PFX##_absorb (st, ad, ad_len);                                            \
    size_t max_blk = 0;                                                       \
    size_t fast_blk = (size_t)-1;                                             \
    for (int j = 0; j < LANES; j++)                                           \
      {                                                                       \
        if (ct_len[j] / 16 > max_blk)                                         \
          max_blk = ct_len[j] / 16;                                           \
        if (ct_len[j] / 16 < fast_blk)                                        \
          fast_blk = ct_len[j] / 16;                                          \
      }                                                                       \
    for (size_t b = 0; b < fast_blk; b++)                                     \
      {                                                                       \
        __m128i p[LANES];                                                     \
        for (int j = 0; j < LANES; j++)                                       \
          p[j] = _mm_loadu_si128 (                                            \
              (const __m128i *)(const void *)(ct[j] + b * 16));               \
        VEC m = PFX##_xor (PFX##_gather (p), PFX##_ks (st));                  \
        __m128i op[LANES];                                                    \
        PFX##_scatter (m, op);                                                \
        for (int j = 0; j < LANES; j++)                                       \
          _mm_storeu_si128 ((__m128i *)(void *)(pt[j] + b * 16), op[j]);      \
        PFX##_upd (st, m);                                                    \
      }                                                                       \
    for (size_t b = fast_blk; b < max_blk; b++)                               \
      {                                                                       \
        __m128i p[LANES];                                                     \
        int active = 0;                                                       \
        for (int j = 0; j < LANES; j++)                                       \
          {                                                                   \
            if (b < ct_len[j] / 16)                                           \
              {                                                               \
                p[j] = _mm_loadu_si128 (                                      \
                    (const __m128i *)(const void *)(ct[j] + b * 16));         \
                active |= 1 << j;                                             \
              }                                                               \
            else                                                              \
              p[j] = _mm_setzero_si128 ();                                    \
          }                                                                   \
        VEC m = PFX##_xor (PFX##_gather (p), PFX##_ks (st));                  \
        __m128i op[LANES];                                                    \
        PFX##_scatter (m, op);                                                \
        for (int j = 0; j < LANES; j++)                                       \
          if (active & (1 << j))                                              \
            _mm_storeu_si128 ((__m128i *)(void *)(pt[j] + b * 16), op[j]);    \
        PFX##_upd_m (st, m, active);                                          \
      }                                                                       \
    {                                                                         \
      __m128i p[LANES];                                                       \
      int active = 0;                                                         \
      for (int j = 0; j < LANES; j++)                                         \
        {                                                                     \
          if (!(ct_len[j] % 16))                                              \
            {                                                                 \
              p[j] = _mm_setzero_si128 ();                                    \
              continue;                                                       \
            }                                                                 \
          active |= 1 << j;                                                   \
          size_t i = ct_len[j] - ct_len[j] % 16;                              \
          uint8_t pad[16] = { 0 };                                            \
          memcpy (pad, ct[j] + i, ct_len[j] % 16);                            \
          p[j] = _mm_loadu_si128 ((const __m128i *)(const void *)pad);        \
        }                                                                     \
      if (active)                                                             \
        {                                                                     \
          VEC m = PFX##_xor (PFX##_gather (p), PFX##_ks (st));                \
          __m128i op[LANES];                                                  \
          PFX##_scatter (m, op);                                              \
          __m128i mp[LANES];                                                  \
          for (int j = 0; j < LANES; j++)                                     \
            {                                                                 \
              if (!(active & (1 << j)))                                       \
                {                                                             \
                  mp[j] = _mm_setzero_si128 ();                               \
                  continue;                                                   \
                }                                                             \
              size_t i = ct_len[j] - ct_len[j] % 16;                          \
              uint8_t out[16];                                                \
              _mm_storeu_si128 ((__m128i *)(void *)out, op[j]);               \
              memcpy (pt[j] + i, out, ct_len[j] % 16);                        \
              memset (out + (ct_len[j] % 16), 0, 16 - (ct_len[j] % 16));      \
              mp[j] = _mm_loadu_si128 ((const __m128i *)(const void *)out);   \
            }                                                                 \
          PFX##_upd_m (st, PFX##_gather (mp), active);                        \
        }                                                                     \
    }                                                                         \
    uint8_t calc[LANES][AGV_MAC_SZ];                                          \
    uint8_t *calc_ptr[LANES];                                                 \
    for (int j = 0; j < LANES; j++)                                           \
      calc_ptr[j] = calc[j];                                                  \
    PFX##_mac (st, calc_ptr, ad_len, ct_len);                                 \
    for (int j = 0; j < LANES; j++)                                           \
      {                                                                       \
        if (crypto_verify_16 (calc[j], mac[j]) != 0)                          \
          {                                                                   \
            memset (pt[j], 0, ct_len[j]);                                     \
            rc[j] = -1;                                                       \
          }                                                                   \
        else                                                                  \
          rc[j] = 0;                                                          \
      }                                                                       \
  }

AGV_DEF (agv256, __m256i, 2, AGV_T256)
AGV_DEF (agv512, __m512i, 4, AGV_T512)

AGV_T256 static void
agv256_enc4 (uint8_t *ct[4], uint8_t *ct2[4], uint8_t *mac[4],
             const uint8_t *pt[4], const size_t pt_len[4], uint8_t *pt2[4],
             const size_t pt2_len[4], const uint8_t *ad[4],
             const size_t ad_len[4], const uint8_t *nonce[4],
             const uint8_t key[32])
{
  agv256_enc (ct, ct2, mac, pt, pt_len, pt2, pt2_len, ad, ad_len, nonce,
              key);
  agv256_enc (ct + 2, ct2 + 2, mac + 2, pt + 2, pt_len + 2, pt2 + 2,
              pt2_len + 2, ad + 2, ad_len + 2, nonce + 2, key);
}

AGV_T256 static void
agv256_dec4 (uint8_t *pt[4], const uint8_t *ct[4], const size_t ct_len[4],
             const uint8_t *mac[4], const uint8_t *ad[4],
             const size_t ad_len[4], const uint8_t *nonce[4],
             const uint8_t key[32], int rc[4])
{
  agv256_dec (pt, ct, ct_len, mac, ad, ad_len, nonce, key, rc);
  agv256_dec (pt + 2, ct + 2, ct_len + 2, mac + 2, ad + 2, ad_len + 2,
              nonce + 2, key, rc + 2);
}

AGV_T512 static void
agv512_enc4 (uint8_t *ct[4], uint8_t *ct2[4], uint8_t *mac[4],
             const uint8_t *pt[4], const size_t pt_len[4], uint8_t *pt2[4],
             const size_t pt2_len[4], const uint8_t *ad[4],
             const size_t ad_len[4], const uint8_t *nonce[4],
             const uint8_t key[32])
{
  agv512_enc (ct, ct2, mac, pt, pt_len, pt2, pt2_len, ad, ad_len, nonce,
              key);
}

AGV_T512 static void
agv512_dec4 (uint8_t *pt[4], const uint8_t *ct[4], const size_t ct_len[4],
             const uint8_t *mac[4], const uint8_t *ad[4],
             const size_t ad_len[4], const uint8_t *nonce[4],
             const uint8_t key[32], int rc[4])
{
  agv512_dec (pt, ct, ct_len, mac, ad, ad_len, nonce, key, rc);
}

static uint64_t
agv_xgetbv0 (void)
{
  unsigned int lo, hi;
  __asm__ volatile ("xgetbv" : "=a" (lo), "=d" (hi) : "c" (0));
  return ((uint64_t)hi << 32) | lo;
}

int
ag_vaes_init (AgVaesEnc4Fn *enc4, AgVaesDec4Fn *dec4)
{
  *enc4 = NULL;
  *dec4 = NULL;
  unsigned int a, b, c, d;
  if (!__get_cpuid (1, &a, &b, &c, &d))
    return 0;
  if (!(c & bit_AES) || !(c & bit_OSXSAVE) || !(c & bit_AVX))
    return 0;
  uint64_t xcr0 = agv_xgetbv0 ();
  if ((xcr0 & 0x6) != 0x6)
    return 0;
  if (!__get_cpuid_count (7, 0, &a, &b, &c, &d))
    return 0;
  if (!(c & bit_VAES))
    return 0;
  if ((b & bit_AVX512F) && (xcr0 & 0xe6) == 0xe6)
    {
      *enc4 = agv512_enc4;
      *dec4 = agv512_dec4;
      return 512;
    }
  if (b & bit_AVX2)
    {
      *enc4 = agv256_enc4;
      *dec4 = agv256_dec4;
      return 256;
    }
  return 0;
}

#else

int
ag_vaes_init (AgVaesEnc4Fn *enc4, AgVaesDec4Fn *dec4)
{
  *enc4 = NULL;
  *dec4 = NULL;
  return 0;
}

#endif
