#pragma once
#include "config.h"
#include "crypto.h"
#include "route.h"
#include "udp.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct
{
  UdpMsg msgs[UDP_PND_MAX];
  int count;
  uint8_t hop;
  uint8_t mac[6];
  Cry *cry;
  const UdpRxPkt *input;
} FwdBatch;

void fwd_flush (FwdBatch *batch, Udp *udp, Rt *rt, uint64_t ts);
bool rel_fwd_dat (Udp *udp, Cry *cry_ctx, Rt *rt, const Cfg *cfg,
                  const uint8_t dest_mac[6], uint8_t *vnet_frame,
                  size_t vnet_len, uint8_t hop_c, uint64_t ts,
                  const uint8_t src_ip[16], uint16_t src_port, FwdBatch *batch);

bool relay_fwd_frag (Udp *udp, Cry *cry_ctx, Rt *rt, const Cfg *cfg,
                     const uint8_t dest_mac[6], uint32_t mid,
                     uint32_t frag_off, bool mf_in, const uint8_t *chunk,
                     size_t chunk_len, uint8_t hop_c, uint64_t ts,
                     const uint8_t s_ip[16], uint16_t s_port);
