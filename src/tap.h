#pragma once
#include "config.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#define ETH_HLEN 14

typedef struct
{
  bool tcp_gso;
  bool udp_gso;
  bool sndbuf_ok;
  bool txq_ok;
} TapCaps;

int tap_init (const char *name);
const TapCaps *tap_caps (void);
void tap_stl_rm (const char *name);
void tap_iface_cleanup (const char *name);
int tap_setup (const Cfg *cfg);
int tap_link_up (const char *name);
int tap_mtu_set (const char *name, uint16_t mtu);
