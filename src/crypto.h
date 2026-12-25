#pragma once
#include "config.h"
#include "ibs.h"
#include "packet.h"
#include <stdbool.h>
#include <pthread.h>
#include <stddef.h>
#include <stdatomic.h>
#include <stdint.h>

#define CRY_NONCE_WIRE_SZ PKT_NONCE_SZ
#define CRY_NONCE_SID_SZ PKT_NONCE_SID_SZ
#define CRY_MAC_SZ PKT_MAC_SZ
#define CRY_KX_PUB_SZ 32
#define CRY_KX_SEC_SZ 32

typedef struct
{
  uint8_t mac[6];
  uint8_t peer_pk[CRY_KX_PUB_SZ];
  uint8_t tx_key[32];
  uint8_t rx_key[32];
  uint8_t tx_sid[CRY_NONCE_SID_SZ];
  uint8_t rx_sid[CRY_NONCE_SID_SZ];
  uint8_t prev_rx_key[32];
  uint8_t prev_rx_sid[CRY_NONCE_SID_SZ];
  uint64_t prev_rx_exp_ms;
  bool ready;
} CryPeer;

typedef struct
{
  uint8_t key[32];
  uint8_t n_sid[CRY_NONCE_SID_SZ];
  uint8_t kx_pk[CRY_KX_PUB_SZ];
  uint8_t kx_sk[CRY_KX_SEC_SZ];
  uint64_t kx_rot_ms;
  CryPeer *peer_arr;
  uint32_t peer_cnt;
  uint32_t peer_cap;
  pthread_mutex_t mtx;
  _Atomic uint64_t cnt;
  bool auth_ibs;
  uint8_t ibs_mpk[96];
  uint8_t ibs_sk[48];
  uint8_t ibs_ckie_key[IBS_CKIE_SZ];
} Cry;

typedef struct
{
  uint8_t mac[6];
  uint8_t key[32];
  uint8_t sid[CRY_NONCE_SID_SZ];
  bool is_val;
} CryKey;

bool cry_tx_key_get (Cry *s, const uint8_t dst_mac[6], CryKey *out);
bool cry_rx_key_get (Cry *s, const uint8_t src_mac[6],
                     const uint8_t nonce[CRY_NONCE_WIRE_SZ], CryKey *out);
void cry_key_clr (CryKey *k);
typedef struct
{
  const uint8_t *pt;
  size_t pt_len;
  const uint8_t *ad;
  size_t ad_len;
  uint64_t cnt;
  uint8_t *nonce;
  uint8_t *mac;
  uint8_t *ct;
  const uint8_t *pt2;
  size_t pt2_len;
  uint8_t *ct2;
} CryEncItm;
typedef struct
{
  const uint8_t *ct;
  size_t ct_len;
  const uint8_t *ad;
  size_t ad_len;
  const uint8_t *nonce;
  const uint8_t *mac;
  uint8_t *pt;
  int rc;
} CryDecItm;
int cry_key_enc_cnt4 (const CryKey *k, CryEncItm itm[4]);
void cry_key_dec4 (const CryKey *k, CryDecItm itm[4]);
int cry_key_enc_cnt2 (const CryKey *k, uint64_t cnt, const uint8_t *pt,
                      size_t pt_len, uint8_t *pt2, size_t pt2_len,
                      uint8_t nonce[CRY_NONCE_WIRE_SZ],
                      uint8_t mac[CRY_MAC_SZ], uint8_t *ct);
int cry_key_enc_cnt (const CryKey *k, uint64_t cnt, const uint8_t *pt,
                     size_t pt_len, const uint8_t *ad, size_t ad_len,
                     uint8_t nonce[CRY_NONCE_WIRE_SZ],
                     uint8_t mac[CRY_MAC_SZ], uint8_t *ct);
int cry_key_dec (const CryKey *k, const uint8_t *ct, size_t ct_len,
                 const uint8_t *ad, size_t ad_len,
                 const uint8_t nonce[CRY_NONCE_WIRE_SZ],
                 const uint8_t mac[CRY_MAC_SZ], uint8_t *pt);
int cry_init (Cry *s, const uint8_t psk[32], bool auth_ibs);
void cry_set_ibs (Cry *s, const uint8_t mpk[96], const uint8_t sk[48]);
void cry_free (Cry *s);
uint64_t cry_cnt_take (Cry *s, uint64_t n);
const uint8_t *cry_kx_pub (Cry *s);
void cry_kx_rotate (Cry *s, uint64_t now_ms);
bool cry_peer_rekey (Cry *s, const uint8_t our_mac[6],
                     const uint8_t peer_mac[6],
                     const uint8_t peer_pk[CRY_KX_PUB_SZ]);
bool cry_rx_sid_known (Cry *s, const uint8_t sid[CRY_NONCE_SID_SZ]);
void cry_peer_drop (Cry *s, const uint8_t peer_mac[6]);
void cry_enc (Cry *s, const uint8_t *pt, size_t pt_len, const uint8_t *ad,
              size_t ad_len, uint8_t nonce[CRY_NONCE_WIRE_SZ],
              uint8_t mac[CRY_MAC_SZ], uint8_t *ct);
int cry_enc_to (Cry *s, const uint8_t dst_mac[6], const uint8_t *pt,
                size_t pt_len, const uint8_t *ad, size_t ad_len,
                uint8_t nonce[CRY_NONCE_WIRE_SZ], uint8_t mac[CRY_MAC_SZ],
                uint8_t *ct);
void cry_enc_cnt (const Cry *s, uint64_t cnt, const uint8_t *pt, size_t pt_len,
                  const uint8_t *ad, size_t ad_len,
                  uint8_t nonce[CRY_NONCE_WIRE_SZ], uint8_t mac[CRY_MAC_SZ],
                  uint8_t *ct);
int cry_enc_cnt_to (Cry *s, const uint8_t dst_mac[6], uint64_t cnt,
                    const uint8_t *pt, size_t pt_len, const uint8_t *ad,
                    size_t ad_len, uint8_t nonce[CRY_NONCE_WIRE_SZ],
                    uint8_t mac[CRY_MAC_SZ], uint8_t *ct);
int cry_dec (Cry *s, const uint8_t *ct, size_t ct_len, const uint8_t *ad,
             size_t ad_len, const uint8_t nonce[CRY_NONCE_WIRE_SZ],
             const uint8_t mac[CRY_MAC_SZ], uint8_t *pt);
int cry_dec_from (Cry *s, const uint8_t src_mac[6], const uint8_t *ct,
                  size_t ct_len, const uint8_t *ad, size_t ad_len,
                  const uint8_t nonce[CRY_NONCE_WIRE_SZ],
                  const uint8_t mac[CRY_MAC_SZ], uint8_t *pt,
                  uint8_t matched_mac[6], bool *sid_hit);
