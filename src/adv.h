#pragma once
#include "config.h"
#include "crypto.h"
#include "route.h"
#include "udp.h"

typedef struct Adm Adm;
typedef struct AdvSes AdvSes;

typedef struct
{
  uint8_t mac[6];
  int64_t delay;
  uint8_t loss;
  uint16_t mtu;
} Link;

typedef struct Lsa
{
  uint8_t mac[6];
  uint64_t seq;
  uint64_t received;
  uint8_t *wire;
  uint32_t len;
  Link *links;
  uint8_t *delta;
  uint32_t delta_len;
  uint64_t delta_base;
  uint32_t count;
  UT_hash_handle hh;
} Lsa;

typedef struct Adv
{
  AdvSes *sessions;
  Lsa *db;
  uint64_t last_rev;
  uint64_t revision;
  uint64_t sequence;
  uint32_t packet;
  bool publish;
  bool recalc;
  bool fallback;
} Adv;

bool spf_run (Rt *rt, Lsa *db, bool *fallback);
void adv_init (Adv *adv);
void adv_free (Adv *adv);
void adv_ses_drop (Adv *adv, const uint8_t mac[6]);
void adv_tick (Udp *udp, Cry *cry, Rt *rt, const Cfg *cfg, Adv *adv,
               uint64_t now, Adm *adm);
int adv_on_upd (Adv *adv, Rt *rt, const Cfg *cfg, PPool *pool,
                const uint8_t src[6], const uint8_t *data, size_t len,
                uint64_t now, uint64_t *ack);
void adv_on_ack (Adv *adv, const uint8_t src[6], const uint8_t *data,
                 size_t len, uint64_t now);
uint8_t *adv_ack_bld (Cry *cry, uint64_t seq, const uint8_t dst[6],
                      uint8_t *buf, size_t *len);
