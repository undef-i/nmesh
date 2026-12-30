#include "adm.h"
#include "adv.h"
#include "nbr.h"
#include "utils.h"
#include <stdlib.h>
#include <string.h>

static Adm g_adm;
static bool g_adm_init = false;

Adm *
adm_glob (void)
{
  if (!g_adm_init)
    {
      adm_init (&g_adm);
      g_adm_init = true;
    }
  return &g_adm;
}

void
adm_init (Adm *a)
{
  memset (a, 0, sizeof (*a));
  pthread_mutex_init (&a->mtx, NULL);
}

void
adm_lock (Adm *a)
{
  pthread_mutex_lock (&a->mtx);
}

void
adm_unlock (Adm *a)
{
  pthread_mutex_unlock (&a->mtx);
}

static bool
ep_eq (const uint8_t ip1[16], uint16_t p1, const uint8_t ip2[16], uint16_t p2)
{
  return p1 == p2 && memcmp (ip1, ip2, 16) == 0;
}

static bool
adm_ep_static (Rt *rt, const uint8_t ip[16], uint16_t port)
{
  if (!rt || !ip || port == 0)
    return false;
  for (uint32_t i = 0; i < rt->cnt; i++)
    {
      Re *re = &rt->re_arr[i];
      if (re->r2d != 0 || !re->is_static)
        continue;
      if (re->ep_port == port && memcmp (re->ep_ip, ip, 16) == 0)
        return true;
    }
  return false;
}

AdmEnt *
adm_fnd (Adm *a, const uint8_t mac[6])
{
  if (!a || !mac)
    return NULL;
  for (uint32_t i = 0; i < a->cnt; i++)
    if (memcmp (a->arr[i].mac, mac, 6) == 0)
      return &a->arr[i];
  return NULL;
}

AdmEnt *
adm_get (Adm *a, const Cfg *cfg, const uint8_t mac[6])
{
  AdmEnt *e = adm_fnd (a, mac);
  if (e)
    return e;
  if (a->cnt == a->cap)
    {
      uint32_t ncap = a->cap ? a->cap * 2 : 16;
      AdmEnt *na = realloc (a->arr, (size_t)ncap * sizeof (AdmEnt));
      if (!na)
        return NULL;
      a->arr = na;
      a->cap = ncap;
    }
  e = &a->arr[a->cnt++];
  memset (e, 0, sizeof (*e));
  memcpy (e->mac, mac, 6);
  e->st = ADM_UNKNOWN;
  e->chal_buck = 0;
  if (cfg)
    e->p2p_ok = cfg->p2p;
  return e;
}

const char *
adm_st_name (AdmSt st)
{
  switch (st)
    {
    case ADM_PROBING:
      return "probing";
    case ADM_ADMITTED:
      return "admitted";
    case ADM_SUSPECT:
      return "suspect";
    case ADM_DEAD:
      return "dead";
    default:
      return "unknown";
    }
}

static const Re *
adm_source (const Rt *rt, const uint8_t mac[6], const uint8_t ip[16],
            uint16_t port)
{
  for (uint32_t idx = 0; idx < rt->cnt; idx++)
    {
      const Re *peer = &rt->re_arr[idx];
      if (!peer->r2d && !memcmp (peer->mac, mac, 6)
          && ep_eq (peer->ep_ip, peer->ep_port, ip, port))
        return peer;
    }
  return NULL;
}

static void
adm_restart (Adm *a, Cry *cry, Rt *rt, Adv *adv, AdmEnt *e, uint64_t new_sid,
             uint64_t ts)
{
  (void)a;
  e->st = ADM_PROBING;
  if (e->ep_ok)
    {
      memcpy (e->cand_ip, e->ep_ip, 16);
      e->cand_port = e->ep_port;
      e->cand_ok = true;
    }
  e->kx_cur = false;
  e->chal_ok = false;
  e->ep_ok = false;
  if (cry)
    cry_peer_drop (cry, e->mac);
  if (rt)
    rt_adm_sess (rt, e->mac, new_sid, ts);
  if (adv)
    adv_ses_drop (adv, e->mac);
  e->sid = new_sid;
  e->sid_ok = true;
  e->ts_adm = 0;
  e->ts_pong = 0;
}

static void
adm_admit (Adm *a, Cry *cry, Rt *rt, const Cfg *cfg, AdmEnt *e,
           const uint8_t ip[16], uint16_t port, uint64_t sid,
           const uint8_t *kx, bool is_pong, bool from_tcp, uint64_t ts)
{
  (void)a;
  e->cand_ok = false;
  e->st = ADM_ADMITTED;
  if (sid != 0)
    {
      e->sid = sid;
      e->sid_ok = true;
    }
  if (kx && !from_tcp && cry)
    {
      if (cry_peer_rekey (cry, cfg->mac, e->mac, kx))
        e->kx_cur = true;
    }
  e->chal_ok = false;
  e->ts_adm = ts;
  e->ts_seen = ts;
  if (is_pong)
    e->ts_pong = ts;
  if (rt && ip && port)
    rt_ep_upd (rt, e->mac, ip, port, from_tcp ? TP_MASK_TCP : TP_MASK_UDP, ts);
}

static void
adm_chal_issue (Adm *a, Cry *cry, AdmEnt *e, const uint8_t ip[16],
                uint16_t port, AdjOut *out)
{
  uint64_t bucket = wall_ts () / IBS_TS_SKEW_MAX;
  if (e)
    {
      if (e->chal_ok && e->chal_buck == bucket)
        {
          out->res = ADJ_CHAL;
          ibs_ckie_calc (cry->ibs_ckie_key, e->mac, ip, port, bucket,
                         out->ckie_pl);
          return;
        }
      e->chal_ok = true;
      e->chal_buck = bucket;
      e->chal_cnt++;
    }
  else
    a->chal_oth++;
  out->res = ADJ_CHAL;
  ibs_ckie_calc (cry->ibs_ckie_key, e ? e->mac : out->mac, ip, port, bucket,
                 out->ckie_pl);
}

static void
adm_seed_i (Adm *a, Rt *rt, const Cfg *cfg, PPool *pool)
{
  if (!a || !rt || !cfg)
    return;
  for (uint32_t i = 0; i < rt->cnt; i++)
    {
      Re *re = &rt->re_arr[i];
      if (re->r2d != 0 || re->ep_port == 0)
        continue;
      if (memcmp (re->mac, cfg->mac, 6) == 0)
        continue;
      if (!MAC_IS_VAL (re->mac))
        continue;
      AdmEnt *e = adm_get (a, cfg, re->mac);
      if (!e)
        continue;
      e->is_static = e->is_static || re->is_static;
      memcpy (e->seed_ip, re->ep_ip, 16);
      e->seed_port = re->ep_port;
      if (e->st == ADM_UNKNOWN)
        {
          e->st = ADM_PROBING;
          memcpy (e->cand_ip, re->ep_ip, 16);
          e->cand_port = re->ep_port;
          e->cand_ok = true;
        }
    }
  if (pool)
    {
      for (int i = 0; i < pool->cnt; i++)
        {
          bool known = false;
          for (uint32_t j = 0; j < a->cnt; j++)
            if (a->arr[j].cand_ok
                && ep_eq (a->arr[j].cand_ip, a->arr[j].cand_port,
                          pool->re_arr[i].ip, pool->re_arr[i].port))
              known = true;
          (void)known;
        }
    }
}

void
adm_seed (Adm *a, Rt *rt, const Cfg *cfg, PPool *pool)
{
  adm_lock (a);
  adm_seed_i (a, rt, cfg, pool);
  adm_unlock (a);
}

static void
adm_evidence_i (Adm *a, const Cfg *cfg, const uint8_t mac[6],
                const uint8_t ip[16], uint16_t port)
{
  if (!a || !mac || !MAC_IS_VAL (mac) || port == 0)
    return;
  AdmEnt *e = adm_get (a, cfg, mac);
  if (!e)
    return;
  if (e->st == ADM_ADMITTED || e->st == ADM_SUSPECT)
    return;
  memcpy (e->cand_ip, ip, 16);
  e->cand_port = port;
  e->cand_ok = true;
  if (e->st == ADM_UNKNOWN || e->st == ADM_DEAD)
    e->st = ADM_PROBING;
}

void
adm_evidence (Adm *a, const Cfg *cfg, const uint8_t mac[6],
              const uint8_t ip[16], uint16_t port)
{
  adm_lock (a);
  adm_evidence_i (a, cfg, mac, ip, port);
  adm_unlock (a);
}

Re *
adm_on_ckie (Adm *a, Rt *rt, const uint8_t src_ip[16], uint16_t src_port,
             const uint8_t *pl, size_t pl_len, uint64_t ts)
{
  if (!a || !rt || !pl || pl_len != IBS_CKIE_PL_SZ)
    return NULL;
  bool matched = false;
  Re *retry = NULL;
  for (uint32_t idx = 0; idx < rt->cnt; idx++)
    {
      Re *peer = &rt->re_arr[idx];
      if (peer->r2d || !peer->prb_udp || !peer->prb_tok || ts < peer->attempt_ts
          || rt_ka_due (peer, ts)
          || !ep_eq (peer->ep_ip, peer->ep_port, src_ip, src_port))
        continue;
      matched = true;
      if (!peer->challenged)
        {
          memcpy (peer->ibs_ckie, pl, IBS_CKIE_SZ);
          peer->ibs_ckie_ok = true;
          peer->challenged = true;
          if (!retry)
            retry = peer;
        }
    }
  if (matched)
    return retry;
  adm_lock (a);
  a->drop_ckie_oth++;
  adm_unlock (a);
  return NULL;
}

static void
adm_tcp_auth_i (Adm *a, Cry *cry, Rt *rt, Adv *adv, const Cfg *cfg,
                const uint8_t mac[6], const uint8_t ip[16], uint16_t port,
                uint64_t sid, uint64_t ts)
{
  AdmEnt *e = adm_get (a, cfg, mac);
  if (!e)
    return;
  e->tp_tcp = true;
  e->ts_seen = ts;
  if (e->sid_ok && sid != 0 && sid != e->sid
      && (e->st == ADM_ADMITTED || e->st == ADM_SUSPECT))
    adm_restart (a, cry, rt, adv, e, sid, ts);
  adm_admit (a, cry, rt, cfg, e, ip, port, sid, NULL, false, true, ts);
}

void
adm_tcp_auth (Adm *a, Cry *cry, Rt *rt, Adv *adv, const Cfg *cfg,
              const uint8_t mac[6], const uint8_t ip[16], uint16_t port,
              uint64_t sid, uint64_t ts)
{
  adm_lock (a);
  adm_tcp_auth_i (a, cry, rt, adv, cfg, mac, ip, port, sid, ts);
  adm_unlock (a);
}

static void
adm_tcp_close_i (Adm *a, const uint8_t mac[6])
{
  AdmEnt *e = adm_fnd (a, mac);
  if (e)
    e->tp_tcp = false;
}

void
adm_tcp_close (Adm *a, const uint8_t mac[6])
{
  adm_lock (a);
  adm_tcp_close_i (a, mac);
  adm_unlock (a);
}

static void
adm_judge_ibs_i (Adm *a, Cry *cry, Rt *rt, Adv *adv, const Cfg *cfg,
                 uint8_t pt_type, const uint8_t *pl, size_t pl_sz,
                 const uint8_t *sig,
                 const uint8_t src_ip[16], uint16_t src_port, bool from_tcp,
                 uint64_t ts, AdjOut *out)
{
  memset (out, 0, sizeof (*out));
  out->res = ADJ_DROP;
  bool is_ping = (pt_type == PT_PING);
  uint64_t req_ts = 0, peer_sid = 0, peer_rx = 0, tok = 0;
  uint8_t claimed[6];
  int prc;
  if (is_ping)
    prc = on_ping (pl, pl_sz, &req_ts, &peer_sid, claimed, NULL, &tok);
  else
    prc = on_pong (pl, pl_sz, &req_ts, &peer_sid, claimed, NULL, &peer_rx,
                   &tok);
  if (prc != 0 || !MAC_IS_VAL (claimed)
      || memcmp (claimed, cfg->mac, 6) == 0)
    {
      a->drop_oth++;
      return;
    }
  memcpy (out->mac, claimed, 6);
  out->has_mac = true;
  const uint8_t *kx = is_ping ? on_ping_kx (pl, pl_sz)
                              : on_pong_kx (pl, pl_sz);
  if (from_tcp)
    kx = NULL;
  AdmEnt *e = adm_fnd (a, claimed);
  if (e)
    e->ts_seen = ts;
  if (e && !cfg->p2p && !e->is_static && !from_tcp)
    {
      if (adm_ep_static (rt, src_ip, src_port))
        e->is_static = true;
      else
        {
          e->drop_state++;
          return;
        }
    }
  if (!src_ip || !src_port || !rt || (!from_tcp && (!sig || !cry)))
    return;
  bool verified = from_tcp;
  if (is_ping && !from_tcp && e
      && (e->st == ADM_ADMITTED || e->st == ADM_SUSPECT))
    {
      const Re *peer = adm_source (rt, claimed, src_ip, src_port);
      verified = peer && peer->state == RT_ACT;
    }
  bool ckie_ok = false;
  if (is_ping && !verified)
    {
      if (pl_sz < IBS_PING_PL_SZ)
        return;
      const uint8_t *ckie = pl + IBS_PING_CKIE_OFF;
      bool has_ckie = false;
      for (int i = 0; i < IBS_CKIE_SZ; i++)
        if (ckie[i] != 0)
          has_ckie = true;
      if (has_ckie)
        {
          uint64_t bucket = wall_ts () / IBS_TS_SKEW_MAX;
          uint8_t want[IBS_CKIE_SZ];
          ibs_ckie_calc (cry->ibs_ckie_key, claimed, src_ip, src_port,
                         bucket, want);
          ckie_ok = memcmp (want, ckie, IBS_CKIE_SZ) == 0;
          if (!ckie_ok)
            {
              ibs_ckie_calc (cry->ibs_ckie_key, claimed, src_ip, src_port,
                             bucket - 1, want);
              ckie_ok = memcmp (want, ckie, IBS_CKIE_SZ) == 0;
            }
          if (!ckie_ok && e)
            e->drop_ckie++;
        }
    }
  if (!is_ping && !rt_probe_match (rt, claimed, tok, req_ts, src_ip,
                                   src_port, ts))
    {
      if (e)
        e->drop_tok++;
      else
        a->drop_oth++;
      return;
    }
  if (is_ping && !verified && !ckie_ok)
    {
      if (!e)
        e = adm_get (a, cfg, claimed);
      if (e)
        {
          memcpy (e->cand_ip, src_ip, 16);
          e->cand_port = src_port;
          e->cand_ok = true;
          if (e->st == ADM_UNKNOWN || e->st == ADM_DEAD)
            e->st = ADM_PROBING;
        }
      adm_chal_issue (a, cry, e, src_ip, src_port, out);
      return;
    }
  if (!from_tcp && !ibs_verify (cry->ibs_mpk, claimed, 6, pl, pl_sz, sig))
    {
      if (e)
        e->drop_ibs++;
      else
        a->drop_oth++;
      return;
    }
  if (!e)
    e = adm_get (a, cfg, claimed);
  if (!e)
    {
      a->drop_oth++;
      return;
    }
  if (e->sid_ok && peer_sid && peer_sid != e->sid
      && (e->st == ADM_ADMITTED || e->st == ADM_SUSPECT))
    adm_restart (a, cry, rt, adv, e, peer_sid, ts);
  adm_admit (a, cry, rt, cfg, e, src_ip, src_port, peer_sid, kx, !is_ping,
             from_tcp, ts);
  out->res = ADJ_ADMIT;
}

void
adm_judge_ibs (Adm *a, Cry *cry, Rt *rt, Adv *adv, const Cfg *cfg,
               uint8_t pt_type, const uint8_t *pl, size_t pl_sz,
               const uint8_t *sig,
               const uint8_t src_ip[16], uint16_t src_port, bool from_tcp,
               uint64_t ts, AdjOut *out)
{
  adm_lock (a);
  adm_judge_ibs_i (a, cry, rt, adv, cfg, pt_type, pl, pl_sz, sig, src_ip,
                   src_port, from_tcp, ts, out);
  adm_unlock (a);
}

static bool
adm_judge_aead_i (Adm *a, Rt *rt, const Cfg *cfg, const uint8_t mac[6],
                  bool has_mac, const uint8_t src_ip[16], uint16_t src_port,
                  uint8_t tp_mask, uint64_t ts, AdjOut *out)
{
  memset (out, 0, sizeof (*out));
  out->res = ADJ_DROP;
  if (!has_mac || !mac || !MAC_IS_VAL (mac)
      || memcmp (mac, cfg->mac, 6) == 0)
    {
      a->drop_oth++;
      return false;
    }
  memcpy (out->mac, mac, 6);
  out->has_mac = true;
  AdmEnt *e = adm_fnd (a, mac);
  if (!e)
    {
      a->drop_oth++;
      return false;
    }
  e->ts_seen = ts;
  if (!cfg->p2p && !e->is_static)
    {
      if (adm_ep_static (rt, src_ip, src_port))
        e->is_static = true;
      else
        {
          e->drop_state++;
          return false;
        }
    }
  if (e->st != ADM_ADMITTED && e->st != ADM_SUSPECT)
    {
      e->drop_state++;
      return false;
    }
  if (rt && src_ip && src_port
      && (!e->ep_ok || !ep_eq (e->ep_ip, e->ep_port, src_ip, src_port)))
    {
      const Re *peer = adm_source (rt, mac, src_ip, src_port);
      if (!peer || !(peer->tp_mask & tp_mask))
        rt_ep_upd (rt, mac, src_ip, src_port, tp_mask, ts);
    }
  e->ts_adm = ts;
  if (e->st == ADM_SUSPECT)
    e->st = ADM_ADMITTED;
  out->res = ADJ_ADMIT;
  return true;
}

bool
adm_judge_aead (Adm *a, Rt *rt, const Cfg *cfg, const uint8_t mac[6],
                bool has_mac, const uint8_t src_ip[16], uint16_t src_port,
                uint8_t tp_mask, uint64_t ts, AdjOut *out)
{
  adm_lock (a);
  bool ok = adm_judge_aead_i (a, rt, cfg, mac, has_mac, src_ip, src_port,
                              tp_mask, ts, out);
  adm_unlock (a);
  return ok;
}

static void
adm_tick_i (Adm *a, Rt *rt, Cry *cry, Adv *adv, const Cfg *cfg, uint64_t ts)
{
  if (!a || !rt || !cfg)
    return;
  for (uint32_t i = 0; i < a->cnt; i++)
    {
      AdmEnt *e = &a->arr[i];
      Re *re = rt_dir_ent (rt, e->mac);
      bool all_dead = re != NULL;
      uint64_t dead_ts = 0;
      for (uint32_t idx = 0; all_dead && idx < rt->cnt; idx++)
        {
          const Re *peer = &rt->re_arr[idx];
          if (peer->r2d || memcmp (peer->mac, e->mac, 6))
            continue;
          all_dead = peer->state == RT_DED;
          if (dead_ts < peer->pnd_ts)
            dead_ts = peer->pnd_ts;
        }
      if (all_dead && (e->st == ADM_ADMITTED || e->st == ADM_SUSPECT)
          && !e->tp_tcp && e->ts_adm < dead_ts)
        {
          e->st = ADM_DEAD;
          e->ep_ok = false;
          e->ts_dead = ts;
          e->kx_cur = false;
          e->chal_ok = false;
          if (cry)
            cry_peer_drop (cry, e->mac);
          if (adv)
            adv_ses_drop (adv, e->mac);
        }
      if (e->st == ADM_DEAD && e->is_static)
        {
          e->st = ADM_PROBING;
          memcpy (e->cand_ip, e->seed_ip, 16);
          e->cand_port = e->seed_port;
          e->cand_ok = e->seed_port != 0;
          e->ts_dead = 0;
        }
    }
  for (uint32_t i = 0; i < a->cnt;)
    {
      AdmEnt *e = &a->arr[i];
      if (e->st == ADM_DEAD && !e->is_static && e->ts_dead > 0
          && ts > e->ts_dead && (ts - e->ts_dead) > RT_DED_TS)
        {
          rt_dir_del (rt, e->mac);
          memmove (&a->arr[i], &a->arr[i + 1],
                   (size_t)(a->cnt - i - 1) * sizeof (AdmEnt));
          a->cnt--;
        }
      else
        i++;
    }
}

void
adm_tick (Adm *a, Rt *rt, Cry *cry, Adv *adv, const Cfg *cfg, uint64_t ts)
{
  adm_lock (a);
  adm_tick_i (a, rt, cry, adv, cfg, ts);
  adm_unlock (a);
}
