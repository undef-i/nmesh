#ifndef COMPAT_H
#define COMPAT_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/random.h>

#include "monocypher.h"

#define crypto_scalarmult_BYTES 32
#define crypto_scalarmult_SCALARBYTES 32
#define crypto_generichash_BYTES 32
#define crypto_shorthash_BYTES 8
#define crypto_shorthash_KEYBYTES 16

typedef crypto_blake2b_ctx crypto_generichash_state;

static inline int
crypto_compat_init (void)
{
  return 0;
}

static inline void
mem_zero (void *p, size_t n)
{
  explicit_bzero (p, n);
}

static inline void
randombytes_buf (void *p, size_t n)
{
  uint8_t *b = p;
  while (n > 0)
    {
      ssize_t r = getrandom (b, n, 0);
      if (r < 0)
        continue;
      b += r;
      n -= (size_t)r;
    }
}

static inline uint32_t
randombytes_uniform (uint32_t bound)
{
  uint32_t x;
  uint32_t min = (uint32_t)(-bound) % bound;
  do
    randombytes_buf (&x, sizeof (x));
  while (x < min);
  return x % bound;
}

static inline int
crypto_verify_16 (const uint8_t *x, const uint8_t *y)
{
  uint8_t d = 0;
  for (int i = 0; i < 16; i++)
    d |= x[i] ^ y[i];
  return d == 0 ? 0 : -1;
}

static inline int
crypto_scalarmult_base (uint8_t *pk, const uint8_t *sk)
{
  crypto_x25519_public_key (pk, sk);
  return 0;
}

static inline int
crypto_scalarmult (uint8_t *shared, const uint8_t *sk, const uint8_t *pk)
{
  crypto_x25519 (shared, sk, pk);
  uint8_t d = 0;
  for (int i = 0; i < 32; i++)
    d |= shared[i];
  return d == 0 ? -1 : 0;
}

static inline int
crypto_generichash (uint8_t *out, size_t out_len, const uint8_t *in,
                    size_t in_len, const uint8_t *key, size_t key_len)
{
  if (key && key_len > 0)
    crypto_blake2b_keyed (out, out_len, key, key_len, in, in_len);
  else
    crypto_blake2b (out, out_len, in, in_len);
  return 0;
}

static inline int
crypto_generichash_init (crypto_generichash_state *st, const uint8_t *key,
                         size_t key_len, size_t out_len)
{
  if (key && key_len > 0)
    crypto_blake2b_keyed_init (st, out_len, key, key_len);
  else
    crypto_blake2b_init (st, out_len);
  return 0;
}

static inline int
crypto_generichash_update (crypto_generichash_state *st, const uint8_t *in,
                           size_t in_len)
{
  crypto_blake2b_update (st, in, in_len);
  return 0;
}

static inline int
crypto_generichash_final (crypto_generichash_state *st, uint8_t *out,
                          size_t out_len)
{
  (void)out_len;
  crypto_blake2b_final (st, out);
  return 0;
}

static inline uint64_t
compat_load64 (const uint8_t *p)
{
  uint64_t v;
  memcpy (&v, p, 8);
  return v;
}

static inline int
crypto_shorthash (uint8_t *out, const uint8_t *in, size_t in_len,
                  const uint8_t *key)
{
  uint64_t v0 = 0x736f6d6570736575ULL ^ compat_load64 (key);
  uint64_t v1 = 0x646f72616e646f6dULL ^ compat_load64 (key + 8);
  uint64_t v2 = 0x6c7967656e657261ULL ^ compat_load64 (key);
  uint64_t v3 = 0x7465646279746573ULL ^ compat_load64 (key + 8);
#define COMPAT_ROTL(x, b) (((x) << (b)) | ((x) >> (64 - (b))))
#define COMPAT_SIPROUND()                                                     \
  do                                                                          \
    {                                                                         \
      v0 += v1;                                                               \
      v1 = COMPAT_ROTL (v1, 13);                                              \
      v1 ^= v0;                                                               \
      v0 = COMPAT_ROTL (v0, 32);                                              \
      v2 += v3;                                                               \
      v3 = COMPAT_ROTL (v3, 16);                                              \
      v3 ^= v2;                                                               \
      v0 += v3;                                                               \
      v3 = COMPAT_ROTL (v3, 21);                                              \
      v3 ^= v0;                                                               \
      v2 += v1;                                                               \
      v1 = COMPAT_ROTL (v1, 17);                                              \
      v1 ^= v2;                                                               \
      v2 = COMPAT_ROTL (v2, 32);                                              \
    }                                                                         \
  while (0)
  size_t i = 0;
  for (; i + 8 <= in_len; i += 8)
    {
      uint64_t m = compat_load64 (in + i);
      v3 ^= m;
      COMPAT_SIPROUND ();
      COMPAT_SIPROUND ();
      v0 ^= m;
    }
  uint64_t last = (uint64_t)in_len << 56;
  for (size_t j = i; j < in_len; j++)
    last |= (uint64_t)in[j] << (8 * (j - i));
  v3 ^= last;
  COMPAT_SIPROUND ();
  COMPAT_SIPROUND ();
  v0 ^= last;
  v2 ^= 0xff;
  COMPAT_SIPROUND ();
  COMPAT_SIPROUND ();
  COMPAT_SIPROUND ();
  COMPAT_SIPROUND ();
  uint64_t h = v0 ^ v1 ^ v2 ^ v3;
  memcpy (out, &h, 8);
  return 0;
}

#if defined(__x86_64__)
#include <cpuid.h>
static inline int
cpu_has_pclmul (void)
{
  unsigned int a, b, c, d;
  if (!__get_cpuid (1, &a, &b, &c, &d))
    return 0;
  return (c & bit_PCLMUL) != 0;
}
static inline int
cpu_has_avx (void)
{
  unsigned int a, b, c, d;
  if (!__get_cpuid (1, &a, &b, &c, &d))
    return 0;
  return (c & bit_AVX) != 0;
}
#else
static inline int
cpu_has_pclmul (void)
{
  return 0;
}
static inline int
cpu_has_avx (void)
{
  return 0;
}
#endif

#endif
