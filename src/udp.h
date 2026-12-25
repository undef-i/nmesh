#pragma once
#include "packet.h"
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#define BATCH_MAX 256
#define UDP_PND_MAX BATCH_MAX

typedef struct
{
  uint8_t dst_ip[16];
  uint16_t dst_port;
  size_t data_len;
  uint8_t data[UDP_PL_MAX];
} UdpPMsg;

typedef struct
{
  int fd;
  UdpPMsg *pend_arr;
  uint32_t pend_cap;
  uint32_t pend_head;
  uint32_t pend_cnt;
  void *rx_split_arr;
  uint32_t rx_split_cap;
  uint32_t rx_split_head;
  uint32_t rx_split_cnt;
  uint8_t *rx_split_data;
  uint32_t rx_split_data_cap;
  uint32_t rx_split_data_head;
  uint32_t rx_split_data_len;
  uint8_t (*rx_split_drn_bufs)[UDP_PL_MAX];
  uint8_t (*rx_buf_arr)[UDP_PL_MAX];
  uint8_t (*gro_buf_arr)[65535U];
  bool gso_en;
  bool gro_en;
  int rx_gro_cap;
  pthread_mutex_t tx_mtx;
  _Atomic bool pend_want;
} Udp;

typedef struct
{
  uint8_t dst_ip[16];
  uint16_t dst_port;
  uint8_t *data;
  size_t data_len;
  uint8_t *data2;
  size_t data2_len;
} UdpMsg;

typedef struct
{
  uint8_t *data;
  size_t data_len;
  uint8_t src_ip[16];
  uint16_t src_port;
} UdpRxPkt;

typedef void (*UdpEmsgsizeCallback) (const uint8_t dst_ip[16],
                                     uint16_t dst_port, size_t atmpt_plen);
typedef void (*UdpUnreachCallback) (const uint8_t dst_ip[16],
                                    uint16_t dst_port);
typedef void (*UdpDrainCallback) (void);
int udp_init (Udp *s, uint16_t *port);
void udp_free (Udp *s);
int udp_tx_arr (Udp *s, UdpMsg *msgs, int cnt);
int udp_rx_pkt_arr (Udp *s, UdpRxPkt pkt_arr[], int m_cnt);
int udp_tx (Udp *s, const uint8_t dst_ip[16], uint16_t dst_port,
            const uint8_t *data, size_t data_len);
void udp_emsg_cb_set (UdpEmsgsizeCallback cb);
void udp_unr_cb_set (UdpUnreachCallback cb);
void udp_drn_cb_set (UdpDrainCallback cb);
bool udp_w_want (Udp *s);
int udp_w_hnd (Udp *s);
bool udp_rx_pending (const Udp *s);
uint16_t udp_host_mtu_max (void);
uint16_t udp_ep_mtu_get (const uint8_t dst_ip[16]);
int udp_err_rd (Udp *s, uint8_t dst_ip[16], uint16_t *dst_port, uint16_t *mtu);
void udp_drop_get (uint64_t out[4]);
