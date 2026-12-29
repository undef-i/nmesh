#pragma once
#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>

typedef struct
{
  const uint8_t *frm;
  size_t mac_hl;
  size_t l4_off;
  size_t pl_off;
  size_t pl_len;
  size_t pl_pos;
  size_t seg_pl;
  uint32_t seq0;
  uint32_t sum_base;
  bool is_v6;
  bool tcp;
} VnetSeg;

static inline size_t
vnet_seg_count (const VnetSeg *seg)
{
  return 1 + (seg->pl_len - 1) / seg->seg_pl;
}

static inline bool
vnet_has_gso (const uint8_t *vnet)
{
  return vnet[1] || vnet[4] || vnet[5];
}

bool vnet_seg_parse (const uint8_t *vnet, size_t len, VnetSeg *seg);
bool vnet_seg_next (VnetSeg *seg, uint8_t *dst, size_t *head_len,
                    uint8_t **payload, size_t *pl_len);

void gro_fls_all (int tap_fd);
uint64_t gro_drop_get (void);
void gro_fed (int tap_fd, const uint8_t *vnet_frm, size_t vnet_len, bool zc);
