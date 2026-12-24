#include "frag.h"
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static _Atomic uint64_t g_frag_drop_cnt;

static void
frag_drop_note (void)
{
  atomic_fetch_add_explicit (&g_frag_drop_cnt, 1, memory_order_relaxed);
}

uint64_t
frag_drop_get (void)
{
  return atomic_load_explicit (&g_frag_drop_cnt, memory_order_relaxed);
}

static FBktMeta *g_frag_meta = NULL;
static FBktData *g_frag_data = NULL;
static uint32_t g_frag_cap = 0;

static uint64_t
sys_ts (void)
{
  struct timespec ts;
  clock_gettime (CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static bool
frag_tab_rsv (uint32_t need)
{
  if (need > FRAG_BKT_MAX)
    need = FRAG_BKT_MAX;
  if (need <= g_frag_cap)
    return true;
  uint32_t new_cap = g_frag_cap ? g_frag_cap : FRAG_BKT_CAP_INIT;
  while (new_cap < need)
    {
      if (new_cap > (UINT32_MAX / 2U))
        {
          new_cap = need;
          break;
        }
      new_cap *= 2U;
    }

  if (new_cap > FRAG_BKT_MAX)
    new_cap = FRAG_BKT_MAX;

  FBktMeta *new_meta = calloc ((size_t)new_cap, sizeof (*new_meta));
  if (!new_meta)
    return false;
  FBktData *new_data = calloc ((size_t)new_cap, sizeof (*new_data));
  if (!new_data)
    {
      free (new_meta);
      return false;
    }
  if (g_frag_cap > 0)
    {
      memcpy (new_meta, g_frag_meta, (size_t)g_frag_cap * sizeof (*new_meta));
      memcpy (new_data, g_frag_data, (size_t)g_frag_cap * sizeof (*new_data));
    }
  free (g_frag_meta);
  free (g_frag_data);
  g_frag_meta = new_meta;
  g_frag_data = new_data;
  g_frag_cap = new_cap;
  return true;
}

static bool
frag_bkt_bufs_ensure (FBktData *d)
{
  if (!d)
    return false;
  if (!d->buf)
    {
      d->buf = malloc (FRAG_DATA_MAX);
      if (!d->buf)
        return false;
    }
  if (!d->rx_bmp)
    {
      d->rx_bmp = malloc ((FRAG_DATA_MAX / 8U) + 1U);
      if (!d->rx_bmp)
        {
          free (d->buf);
          d->buf = NULL;
          return false;
        }
    }
  return true;
}

static int
frag_bkt_get (const uint8_t src_mac[6], uint32_t msg_id)
{
  for (uint32_t i = 0; i < g_frag_cap; i++)
    {
      if (!g_frag_meta[i].is_act)
        continue;
      if (g_frag_meta[i].msg_id == msg_id
          && memcmp (g_frag_meta[i].src_mac, src_mac, 6) == 0)
        return (int)i;
    }
  return -1;
}

static int
frag_bkt_new (const uint8_t src_mac[6], uint32_t msg_id)
{
  if (!frag_tab_rsv (g_frag_cap > 0 ? g_frag_cap : FRAG_BKT_CAP_INIT))
    return -1;

  int idx = -1;
  for (uint32_t i = 0; i < g_frag_cap; i++)
    {
      if (!g_frag_meta[i].is_act)
        {
          idx = (int)i;
          break;
        }
    }
  if (idx < 0 && g_frag_cap < FRAG_BKT_MAX)
    {
      uint32_t old_cap = g_frag_cap;
      if (frag_tab_rsv (old_cap + 1U))
        idx = (int)old_cap;
    }
  if (idx < 0)
    {
      uint64_t oldest = UINT64_MAX;
      for (uint32_t i = 0; i < g_frag_cap; i++)
        {
          if (g_frag_meta[i].is_act && g_frag_meta[i].cre_ts < oldest)
            {
              oldest = g_frag_meta[i].cre_ts;
              idx = (int)i;
            }
        }
      if (idx < 0)
        return -1;
      frag_drop_note ();
      g_frag_meta[idx].is_act = false;
    }

  FBktMeta *m = &g_frag_meta[idx];
  FBktData *d = &g_frag_data[idx];
  if (!frag_bkt_bufs_ensure (d))
    return -1;

  memset (m, 0, sizeof (*m));
  memset (d->rx_bmp, 0, (FRAG_DATA_MAX / 8U) + 1U);
  memcpy (m->src_mac, src_mac, 6);
  m->msg_id = msg_id;
  m->cre_ts = sys_ts ();
  m->is_act = true;
  return idx;
}

uint8_t *
frag_asm (const uint8_t src_mac[6], uint32_t msg_id, uint16_t off, bool mf,
          const uint8_t *data, size_t data_len, uint16_t *out_len)
{
  if (!data || data_len == 0)
    return NULL;
  if ((size_t)off + data_len > FRAG_DATA_MAX)
    {
      frag_drop_note ();
      return NULL;
    }

  int idx = frag_bkt_get (src_mac, msg_id);
  if (idx < 0)
    idx = frag_bkt_new (src_mac, msg_id);
  if (idx < 0)
    return NULL;

  FBktMeta *m = &g_frag_meta[idx];
  FBktData *d = &g_frag_data[idx];
  if (!d->buf || !d->rx_bmp)
    return NULL;
  uint16_t end = (uint16_t)((size_t)off + data_len);

  if (!mf)
    {
      if (end == 0 || (m->end_seen && m->tot_len != end))
        {
          frag_drop_note ();
          return NULL;
        }
      m->tot_len = end;
      m->end_seen = true;
    }

  if (m->end_seen && end > m->tot_len)
    {
      frag_drop_note ();
      return NULL;
    }
  memcpy (d->buf + off, data, data_len);
  {
    size_t pos = off;
    size_t left = data_len;
    while (left > 0 && (pos & 7U) != 0)
      {
        uint8_t mask = (uint8_t)(1U << (pos & 7U));
        if ((d->rx_bmp[pos >> 3] & mask) == 0)
          {
            d->rx_bmp[pos >> 3] |= mask;
            m->rx_bytes++;
          }
        pos++;
        left--;
      }
    while (left >= 8)
      {
        uint8_t *byte = &d->rx_bmp[pos >> 3];
        m->rx_bytes += (uint32_t)__builtin_popcount ((unsigned)(~*byte & 0xffU));
        *byte = 0xffU;
        pos += 8;
        left -= 8;
      }
    while (left > 0)
      {
        uint8_t mask = (uint8_t)(1U << (pos & 7U));
        if ((d->rx_bmp[pos >> 3] & mask) == 0)
          {
            d->rx_bmp[pos >> 3] |= mask;
            m->rx_bytes++;
          }
        pos++;
        left--;
      }
  }

  if (m->end_seen && m->rx_bytes == m->tot_len)
    {
      if (out_len)
        *out_len = m->tot_len;
      m->is_act = false;
      return d->buf;
    }
  return NULL;
}

#define FRAG_REAP_INTV_MS 50ULL

void
frag_reap_tk (uint64_t now)
{
  static uint64_t l_reap_ts = 0;
  if (now < l_reap_ts + FRAG_REAP_INTV_MS)
    return;
  l_reap_ts = now;
  for (uint32_t i = 0; i < g_frag_cap; i++)
    {
      if (!g_frag_meta[i].is_act)
        continue;
      if (now < g_frag_meta[i].cre_ts || now - g_frag_meta[i].cre_ts > 1500ULL)
        {
          frag_drop_note ();
          g_frag_meta[i].is_act = false;
        }
    }
}
