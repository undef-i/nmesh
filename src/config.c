#include "config.h"
#include <stdarg.h>
#include <arpa/inet.h>
#include <errno.h>
#include "bogon.h"
#include "ibs.h"
#include "tap.h"
#include "utils.h"
#include <ctype.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <limits.h>
#include "compat.h"
#include <stdio.h>
#include <stdlib.h>
#if defined(__GLIBC__)
#include <malloc.h>
#endif
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

void
cfg_init (Cfg *cfg)
{
  if (!cfg)
    return;
  memset (cfg, 0, sizeof (*cfg));
}

void
cfg_free (Cfg *cfg)
{
  if (!cfg)
    return;
  free (cfg->tp_pref);
  free (cfg->bogon_arr);
  free (cfg->peer_arr);
  free (cfg->addr_arr);
  memset (cfg, 0, sizeof (*cfg));
}

static int
cfg_tp_rsv (Cfg *cfg, size_t need)
{
  if (!cfg)
    return -1;
  if (need <= cfg->tp_pref_cap)
    return 0;
  size_t new_cap = cfg->tp_pref_cap ? cfg->tp_pref_cap : TP_PREF_CAP_INIT;
  while (new_cap < need)
    {
      if (new_cap > (SIZE_MAX / 2U))
        {
          new_cap = need;
          break;
        }
      new_cap *= 2U;
    }
  uint8_t *new_arr = realloc (cfg->tp_pref, sizeof (*new_arr) * new_cap);
  if (!new_arr)
    return -1;
  cfg->tp_pref = new_arr;
  cfg->tp_pref_cap = new_cap;
  return 0;
}

static int
cfg_bogon_rsv (Cfg *cfg, size_t need)
{
  if (!cfg)
    return -1;
  if (need <= cfg->bogon_cap)
    return 0;
  size_t new_cap = cfg->bogon_cap ? cfg->bogon_cap : BOGON_RULE_CAP_INIT;
  while (new_cap < need)
    {
      if (new_cap > (SIZE_MAX / 2U))
        {
          new_cap = need;
          break;
        }
      new_cap *= 2U;
    }
  BogonRule *new_arr = realloc (cfg->bogon_arr, sizeof (*new_arr) * new_cap);
  if (!new_arr)
    return -1;
  cfg->bogon_arr = new_arr;
  cfg->bogon_cap = new_cap;
  return 0;
}

static int
cfg_peer_rsv (Cfg *cfg, size_t need)
{
  if (!cfg)
    return -1;
  if (need <= cfg->peer_cap)
    return 0;
  size_t new_cap = cfg->peer_cap ? cfg->peer_cap : PEER_CAP_INIT;
  while (new_cap < need)
    {
      if (new_cap > (SIZE_MAX / 2U))
        {
          new_cap = need;
          break;
        }
      new_cap *= 2U;
    }
  P *new_arr = realloc (cfg->peer_arr, sizeof (*new_arr) * new_cap);
  if (!new_arr)
    return -1;
  cfg->peer_arr = new_arr;
  cfg->peer_cap = new_cap;
  return 0;
}

int
cfg_cpy (Cfg *dst, const Cfg *src)
{
  if (!dst || !src)
    return -1;
  cfg_init (dst);
  *dst = *src;
  dst->tp_pref = NULL;
  dst->tp_pref_cap = 0;
  dst->bogon_arr = NULL;
  dst->bogon_cap = 0;
  dst->peer_arr = NULL;
  dst->peer_cap = 0;
  dst->addr_arr = NULL;
  dst->addr_cap = 0;
  if (src->tp_pref_len > 0)
    {
      if (cfg_tp_rsv (dst, src->tp_pref_len) != 0)
        {
          cfg_free (dst);
          return -1;
        }
      memcpy (dst->tp_pref, src->tp_pref, src->tp_pref_len);
    }
  if (src->bogon_cnt > 0)
    {
      if (cfg_bogon_rsv (dst, src->bogon_cnt) != 0)
        {
          cfg_free (dst);
          return -1;
        }
      memcpy (dst->bogon_arr, src->bogon_arr,
              sizeof (*dst->bogon_arr) * src->bogon_cnt);
    }
  if (src->addr_cnt > 0)
    {
      dst->addr_arr = malloc (sizeof (*dst->addr_arr) * src->addr_cnt);
      if (!dst->addr_arr)
        {
          cfg_free (dst);
          return -1;
        }
      dst->addr_cap = src->addr_cnt;
      memcpy (dst->addr_arr, src->addr_arr,
              sizeof (*dst->addr_arr) * src->addr_cnt);
    }
  if (src->peer_cnt > 0)
    {
      if (cfg_peer_rsv (dst, src->peer_cnt) != 0)
        {
          cfg_free (dst);
          return -1;
        }
      memcpy (dst->peer_arr, src->peer_arr,
              sizeof (*dst->peer_arr) * src->peer_cnt);
    }
  return 0;
}

static char *
str_trm (char *s)
{
  while (*s && isspace ((unsigned char)*s))
    s++;
  char *end_ptr = s + strlen (s);
  while (end_ptr > s && isspace ((unsigned char)*(end_ptr - 1)))
    end_ptr--;
  *end_ptr = '\0';
  return s;
}

static int
char_to_hex (char c)
{
  if (c >= '0' && c <= '9')
    return c - '0';
  if (c >= 'a' && c <= 'f')
    return c - 'a' + 10;
  if (c >= 'A' && c <= 'F')
    return c - 'A' + 10;
  return -1;
}

static int
hex_dec (const char *s, uint8_t *out, size_t n)
{
  for (size_t i = 0; i < n; i++)
    {
      int hi = char_to_hex (s[i * 2]);
      int lo = char_to_hex (s[i * 2 + 1]);
      if (hi < 0 || lo < 0)
        return -1;
      out[i] = (uint8_t)((hi << 4) | lo);
    }
  return 0;
}

static int cfg_u32_prs (const char *v, unsigned long *out);

int
str_to_v6 (const char *s, uint8_t out[16])
{
  char buf[128];
  if (s[0] == '[')
    {
      const char *r_bkt = strchr (s, ']');
      if (!r_bkt)
        return -1;
      size_t t_len = (size_t)(r_bkt - s - 1);
      if (t_len >= sizeof (buf))
        return -1;
      memcpy (buf, s + 1, t_len);
      buf[t_len] = '\0';
      s = buf;
    }
  return inet_pton (AF_INET6, s, out) == 1 ? 0 : -1;
}

int
str_to_mac (const char *s, uint8_t out[6])
{
  if (!s || strlen (s) != 17)
    return -1;
  for (int i = 0; i < 6; i++)
    {
      int hi = char_to_hex (s[i * 3]);
      int lo = char_to_hex (s[i * 3 + 1]);
      if (hi < 0 || lo < 0)
        return -1;
      if (i < 5 && s[i * 3 + 2] != ':')
        return -1;
      out[i] = (uint8_t)((hi << 4) | lo);
    }
  if (!MAC_IS_VAL (out))
    return -1;
  return 0;
}

static int
addr_cidr_ok (const char *s)
{
  char buf[64];
  if (!s || strlen (s) >= sizeof (buf))
    return -1;
  strcpy (buf, s);
  char *slash = strchr (buf, '/');
  if (!slash)
    return -1;
  *slash = '\0';
  unsigned long pfx = 0;
  if (cfg_u32_prs (slash + 1, &pfx) != 0)
    return -1;
  uint8_t ip[16];
  if (str_to_v6 (buf, ip) == 0)
    return pfx <= 128 ? 0 : -1;
  struct in_addr a4;
  if (inet_pton (AF_INET, buf, &a4) == 1)
    return pfx <= 32 ? 0 : -1;
  return -1;
}

static int
str_to_v4 (const char *s, uint8_t out[16])
{
  uint8_t v4[4];
  if (inet_pton (AF_INET, s, v4) != 1)
    return -1;
  memset (out, 0, 16);
  out[10] = 0xff;
  out[11] = 0xff;
  memcpy (out + 12, v4, 4);
  return 0;
}

static int
p_arr_add (P **arr, size_t *cnt, size_t *cap, const uint8_t ip[16],
           uint16_t port)
{
  for (size_t i = 0; i < *cnt; i++)
    if ((*arr)[i].port == port && memcmp ((*arr)[i].ip, ip, 16) == 0)
      return 0;
  if (*cnt == *cap)
    {
      size_t new_cap = *cap ? *cap * 2U : 4U;
      if (new_cap < *cnt || new_cap > SIZE_MAX / sizeof (**arr))
        return -1;
      P *new_arr = realloc (*arr, sizeof (**arr) * new_cap);
      if (!new_arr)
        return -1;
      *arr = new_arr;
      *cap = new_cap;
    }
  memcpy ((*arr)[*cnt].ip, ip, 16);
  (*arr)[*cnt].port = port;
  (*cnt)++;
  return 0;
}

static int
str_to_p_all (const char *s, P **out, size_t *out_cnt)
{
  P *arr = NULL;
  size_t cnt = 0;
  size_t cap = 0;
  const char *p_str;
  char addr_buf[64];
  if (s[0] == '[')
    {
      const char *r_bkt = strchr (s, ']');
      if (!r_bkt)
        return -1;
      const char *sep = strchr (r_bkt, ':');
      if (!sep)
        return -1;
      p_str = sep + 1;
      size_t addr_len = (size_t)(r_bkt - s - 1);
      if (addr_len >= sizeof (addr_buf))
        return -1;
      memcpy (addr_buf, s + 1, addr_len);
      addr_buf[addr_len] = '\0';
      uint8_t ip[16];
      if (str_to_v6 (addr_buf, ip) != 0)
        return -1;
      unsigned long p_v = 0;
      if (cfg_u32_prs (p_str, &p_v) != 0 || p_v < 1 || p_v > 65535)
        return -1;
      uint16_t port = (uint16_t)p_v;
      if (p_arr_add (&arr, &cnt, &cap, ip, port) != 0)
        goto fail;
    }
  else
    {
      const char *last_sep = strrchr (s, ':');
      if (!last_sep)
        return -1;
      p_str = last_sep + 1;
      size_t addr_len = (size_t)(last_sep - s);
      if (addr_len >= sizeof (addr_buf))
        return -1;
      memcpy (addr_buf, s, addr_len);
      addr_buf[addr_len] = '\0';
      unsigned long p_v = 0;
      if (cfg_u32_prs (p_str, &p_v) != 0 || p_v < 1 || p_v > 65535)
        return -1;
      uint16_t port = (uint16_t)p_v;
      uint8_t ip[16];
      if (strchr (addr_buf, ':'))
        {
          if (str_to_v6 (addr_buf, ip) != 0)
            return -1;
          if (p_arr_add (&arr, &cnt, &cap, ip, port) != 0)
            goto fail;
        }
      else
        {
          if (str_to_v4 (addr_buf, ip) == 0)
            {
              if (p_arr_add (&arr, &cnt, &cap, ip, port) != 0)
                goto fail;
            }
          else
            {
              struct addrinfo hints;
              memset (&hints, 0, sizeof (hints));
              hints.ai_family = AF_UNSPEC;
              hints.ai_socktype = SOCK_DGRAM;
              struct addrinfo *res = NULL;
              if (getaddrinfo (addr_buf, NULL, &hints, &res) != 0 || !res)
                goto fail;
              for (struct addrinfo *ai = res; ai; ai = ai->ai_next)
                {
                  uint8_t resolved[16];
                  if (ai->ai_family == AF_INET)
                    {
                      struct sockaddr_in *sa4
                          = (struct sockaddr_in *)ai->ai_addr;
                      memset (resolved, 0, sizeof (resolved));
                      resolved[10] = 0xff;
                      resolved[11] = 0xff;
                      memcpy (resolved + 12, &sa4->sin_addr, 4);
                    }
                  else if (ai->ai_family == AF_INET6)
                    {
                      struct sockaddr_in6 *sa6
                          = (struct sockaddr_in6 *)ai->ai_addr;
                      memcpy (resolved, &sa6->sin6_addr, 16);
                    }
                  else
                    continue;
                  if (p_arr_add (&arr, &cnt, &cap, resolved, port) != 0)
                    {
                      freeaddrinfo (res);
                      goto fail;
                    }
                }
              freeaddrinfo (res);
              if (cnt == 0)
                return -1;
            }
        }
    }
  if (cnt == 0)
    return -1;
  *out = arr;
  *out_cnt = cnt;
  return 0;
fail:
  free (arr);
  return -1;
}

static int
psk_prs (const char *s, uint8_t out[32])
{
  if (!s || strlen (s) != 64)
    return -1;
  return hex_dec (s, out, 32);
}

static int
bool_prs (const char *s, bool *out)
{
  if (!s || !out)
    return -1;
  if (strcmp (s, "enable") == 0)
    {
      *out = true;
      return 0;
    }
  if (strcmp (s, "disable") == 0)
    {
      *out = false;
      return 0;
    }
  return -1;
}

static int
tp_proto_prs (const char *s, TpProto *out)
{
  if (!s || !out)
    return -1;
  if (strcmp (s, "udp") == 0)
    {
      *out = TP_PROTO_UDP;
      return 0;
    }
  if (strcmp (s, "tcp") == 0)
    {
      *out = TP_PROTO_TCP;
      return 0;
    }
  return -1;
}

static int
tp_cfg_prs (const char *s, Cfg *cfg)
{
  if (!s || !cfg)
    return -1;
  char *buf = strdup (s);
  if (!buf)
    return -1;

  uint8_t mask = 0;
  uint8_t *pref = NULL;
  size_t pref_cap = 0;
  size_t pref_len = 0;
  char *save = NULL;
  for (char *tok = strtok_r (buf, ",", &save); tok != NULL;
       tok = strtok_r (NULL, ",", &save))
    {
      tok = str_trm (tok);
      TpProto proto;
      if (tp_proto_prs (tok, &proto) != 0)
        {
          free (buf);
          free (pref);
          return -1;
        }
      uint8_t bit = tp_proto_mask (proto);
      if ((mask & bit) != 0)
        continue;
      if (pref_len >= pref_cap)
        {
          size_t new_cap = pref_cap ? (pref_cap * 2U) : TP_PREF_CAP_INIT;
          uint8_t *new_pref = realloc (pref, sizeof (*pref) * new_cap);
          if (!new_pref)
            {
              free (buf);
              free (pref);
              return -1;
            }
          pref = new_pref;
          pref_cap = new_cap;
        }
      mask |= bit;
      pref[pref_len++] = (uint8_t)proto;
    }
  if (mask == 0 || pref_len == 0)
    {
      free (buf);
      free (pref);
      return -1;
    }

  free (buf);
  free (cfg->tp_pref);
  cfg->tp_mask = mask;
  cfg->tp_pref_len = pref_len;
  cfg->tp_pref_cap = pref_cap;
  cfg->tp_pref = pref;
  return 0;
}

static void
cfg_ln_err (const char *path, int line_no, const char *fmt, ...)
{
  va_list ap;
  va_start (ap, fmt);
  fprintf (stderr, "config: %s:%d: ", path, line_no);
  vfprintf (stderr, fmt, ap);
  va_end (ap);
  fputc ('\n', stderr);
}

static int
cfg_u32_prs (const char *v, unsigned long *out)
{
  if (!v || !*v)
    return -1;
  char *end = NULL;
  errno = 0;
  unsigned long val = strtoul (v, &end, 10);
  if (errno != 0 || !end || *end != '\0')
    return -1;
  *out = val;
  return 0;
}

static const char *const common_keys[] = {
  "mac", "port", "mtu", "default_phys_mtu", "mtu_probe",
  "transport", "ifname", "p2p", "tap_mode", "auth",
};

static const char *const psk_keys[] = { "key" };

static const char *const ibs_keys[] = { "mpk", "sk" };

enum
{
  SEC_NONE = 0,
  SEC_COMMON,
  SEC_PSK,
  SEC_IBS
};

static int
key_idx (const char *const *keys, size_t n, const char *k)
{
  for (size_t i = 0; i < n; i++)
    {
      if (strcmp (k, keys[i]) == 0)
        return (int)i;
    }
  return -1;
}

static int
key_home (const char *k, const char **sec_name)
{
  if (key_idx (common_keys, sizeof (common_keys) / sizeof (common_keys[0]),
               k)
      >= 0
      || strcmp (k, "address") == 0 || strcmp (k, "addrgenmode") == 0
      || strcmp (k, "peer") == 0 || strcmp (k, "bogon") == 0)
    {
      *sec_name = "common";
      return SEC_COMMON;
    }
  if (key_idx (psk_keys, sizeof (psk_keys) / sizeof (psk_keys[0]), k) >= 0)
    {
      *sec_name = "psk";
      return SEC_PSK;
    }
  if (key_idx (ibs_keys, sizeof (ibs_keys) / sizeof (ibs_keys[0]), k) >= 0)
    {
      *sec_name = "ibs";
      return SEC_IBS;
    }
  return SEC_NONE;
}

int
cfg_load (const char *path, Cfg *cfg)
{
  cfg_init (cfg);
  FILE *fp = fopen (path, "r");
  if (!fp)
    {
      cfg_free (cfg);
      return -1;
    }
  char *line = NULL;
  size_t line_cap = 0;
  int line_no = 0;
  int sec = SEC_NONE;
  unsigned sec_seen = 0;
  unsigned seen_common = 0;
  unsigned seen_psk = 0;
  unsigned seen_ibs = 0;
  int rc = -1;
  while (getline (&line, &line_cap, fp) >= 0)
    {
      line_no++;
      char *l_trm = str_trm (line);
      if (!l_trm[0] || l_trm[0] == '#')
        continue;
      if (l_trm[0] == '[')
        {
          size_t ln = strlen (l_trm);
          if (ln < 3 || l_trm[ln - 1] != ']')
            {
              cfg_ln_err (path, line_no, "invalid section header: %s",
                          l_trm);
              goto out;
            }
          l_trm[ln - 1] = '\0';
          char *nm = str_trm (l_trm + 1);
          int ns;
          if (strcmp (nm, "common") == 0)
            ns = SEC_COMMON;
          else if (strcmp (nm, "psk") == 0)
            ns = SEC_PSK;
          else if (strcmp (nm, "ibs") == 0)
            ns = SEC_IBS;
          else
            {
              cfg_ln_err (path, line_no, "unknown section: %s", nm);
              goto out;
            }
          if (sec_seen & (1U << ns))
            {
              cfg_ln_err (path, line_no, "duplicate section: %s", nm);
              goto out;
            }
          sec_seen |= (1U << ns);
          sec = ns;
          continue;
        }
      if (sec == SEC_NONE)
        {
          cfg_ln_err (path, line_no, "key outside any section");
          goto out;
        }
      char *sep = strchr (l_trm, '=');
      if (!sep)
        {
          cfg_ln_err (path, line_no, "expected key = value");
          goto out;
        }
      *sep = '\0';
      char *k = str_trm (l_trm);
      char *v = str_trm (sep + 1);
      if (sec == SEC_COMMON && strcmp (k, "address") == 0)
        {
          if (addr_cidr_ok (v) != 0)
            {
              cfg_ln_err (path, line_no, "invalid address: %s", v);
              goto out;
            }
          if (cfg->addr_cnt == cfg->addr_cap)
            {
              size_t nc = cfg->addr_cap ? cfg->addr_cap * 2U : 4U;
              AddrEnt *na = realloc (cfg->addr_arr, sizeof (*na) * nc);
              if (!na)
                {
                  cfg_ln_err (path, line_no, "out of memory");
                  goto out;
                }
              cfg->addr_arr = na;
              cfg->addr_cap = nc;
            }
          strcpy (cfg->addr_arr[cfg->addr_cnt++].cidr, v);
          continue;
        }
      if (sec == SEC_COMMON && strcmp (k, "addrgenmode") == 0)
        {
          if (cfg->addrgenmode[0])
            {
              cfg_ln_err (path, line_no, "duplicate key: addrgenmode");
              goto out;
            }
          if (strcmp (v, "eui64") != 0 && strcmp (v, "none") != 0
              && strcmp (v, "stable_secret") != 0
              && strcmp (v, "random") != 0)
            {
              cfg_ln_err (path, line_no, "invalid addrgenmode: %s", v);
              goto out;
            }
          strcpy (cfg->addrgenmode, v);
          continue;
        }
      if (sec == SEC_COMMON && strcmp (k, "peer") == 0)
        {
          P *peers = NULL;
          size_t peer_cnt = 0;
          if (str_to_p_all (v, &peers, &peer_cnt) != 0)
            {
              cfg_ln_err (path, line_no, "invalid peer entry: %s", v);
              goto out;
            }
          if (cfg_peer_rsv (cfg, cfg->peer_cnt + peer_cnt) != 0)
            {
              free (peers);
              cfg_ln_err (path, line_no,
                          "out of memory while expanding peer list");
              goto out;
            }
          memcpy (cfg->peer_arr + cfg->peer_cnt, peers,
                  sizeof (*peers) * peer_cnt);
          cfg->peer_cnt += peer_cnt;
          free (peers);
          continue;
        }
      if (sec == SEC_COMMON && strcmp (k, "bogon") == 0)
        {
          if (cfg_bogon_rsv (cfg, cfg->bogon_cnt + 1U) != 0)
            {
              cfg_ln_err (path, line_no,
                          "out of memory while expanding bogon rules");
              goto out;
            }
          if (!bogon_rule_parse (v, &cfg->bogon_arr[cfg->bogon_cnt]))
            {
              cfg_ln_err (path, line_no, "invalid bogon rule: %s", v);
              goto out;
            }
          cfg->bogon_cnt++;
          continue;
        }
      const char *const *keys = NULL;
      size_t nkeys = 0;
      unsigned *seen = NULL;
      if (sec == SEC_COMMON)
        {
          keys = common_keys;
          nkeys = sizeof (common_keys) / sizeof (common_keys[0]);
          seen = &seen_common;
        }
      else if (sec == SEC_PSK)
        {
          keys = psk_keys;
          nkeys = sizeof (psk_keys) / sizeof (psk_keys[0]);
          seen = &seen_psk;
        }
      else
        {
          keys = ibs_keys;
          nkeys = sizeof (ibs_keys) / sizeof (ibs_keys[0]);
          seen = &seen_ibs;
        }
      int ki = key_idx (keys, nkeys, k);
      if (ki < 0)
        {
          const char *home = NULL;
          if (key_home (k, &home) != SEC_NONE)
            cfg_ln_err (path, line_no, "key %s belongs in section [%s]", k,
                        home);
          else
            cfg_ln_err (path, line_no, "unknown key: %s", k);
          goto out;
        }
      if (*seen & (1U << ki))
        {
          cfg_ln_err (path, line_no, "duplicate key: %s", k);
          goto out;
        }
      *seen |= (1U << ki);
      if (sec == SEC_PSK)
        {
          if (psk_prs (v, cfg->psk) != 0)
            {
              cfg_ln_err (path, line_no, "invalid key value");
              goto out;
            }
          continue;
        }
      if (sec == SEC_IBS)
        {
          if (strcmp (k, "mpk") == 0)
            {
              if (strlen (v) != IBS_MPK_SZ * 2
                  || hex_dec (v, cfg->ibs_mpk, IBS_MPK_SZ) != 0)
                {
                  cfg_ln_err (path, line_no, "invalid mpk value");
                  goto out;
                }
            }
          else if (strlen (v) != IBS_SK_SZ * 2
                   || hex_dec (v, cfg->ibs_sk, IBS_SK_SZ) != 0)
            {
              cfg_ln_err (path, line_no, "invalid sk value");
              goto out;
            }
          continue;
        }
      if (strcmp (k, "mac") == 0)
        {
          if (str_to_mac (v, cfg->mac) != 0)
            {
              cfg_ln_err (path, line_no, "invalid mac: %s", v);
              goto out;
            }
        }
      else if (strcmp (k, "port") == 0)
        {
          unsigned long p_v = 0;
          if (cfg_u32_prs (v, &p_v) != 0 || p_v < 1 || p_v > 65535)
            {
              cfg_ln_err (path, line_no, "invalid port: %s", v);
              goto out;
            }
          cfg->port = (uint16_t)p_v;
          cfg->l_exp = true;
        }
      else if (strcmp (k, "mtu") == 0)
        {
          unsigned long m_v = 0;
          if (cfg_u32_prs (v, &m_v) != 0 || m_v < CFG_MTU_MIN
              || m_v > CFG_MTU_MAX)
            {
              cfg_ln_err (path, line_no, "invalid mtu: %s", v);
              goto out;
            }
          cfg->mtu = (uint16_t)m_v;
        }
      else if (strcmp (k, "default_phys_mtu") == 0)
        {
          unsigned long d_v = 0;
          if (cfg_u32_prs (v, &d_v) != 0 || d_v < CFG_PHYS_MTU_MIN || d_v > 65535)
            {
              cfg_ln_err (path, line_no, "invalid default_phys_mtu: %s", v);
              goto out;
            }
          cfg->default_phys_mtu = (uint16_t)d_v;
        }
      else if (strcmp (k, "mtu_probe") == 0)
        {
          if (bool_prs (v, &cfg->mtu_probe) != 0)
            {
              cfg_ln_err (path, line_no, "invalid mtu_probe value: %s", v);
              goto out;
            }
        }
      else if (strcmp (k, "transport") == 0)
        {
          if (tp_cfg_prs (v, cfg) != 0)
            {
              cfg_ln_err (path, line_no, "invalid transport: %s", v);
              goto out;
            }
        }
      else if (strcmp (k, "ifname") == 0)
        {
          if (!v[0] || strlen (v) >= sizeof (cfg->ifname))
            {
              cfg_ln_err (path, line_no, "invalid ifname: %s", v);
              goto out;
            }
          strcpy (cfg->ifname, v);
        }
      else if (strcmp (k, "p2p") == 0)
        {
          bool en = false;
          if (bool_prs (v, &en) != 0)
            {
              cfg_ln_err (path, line_no, "invalid p2p value: %s", v);
              goto out;
            }
          cfg->p2p = en;
        }
      else if (strcmp (k, "tap_mode") == 0)
        {
          if (strcmp (v, "auto") == 0)
            cfg->tap_mode = TAP_MODE_AUTO;
          else if (strcmp (v, "inline") == 0)
            cfg->tap_mode = TAP_MODE_INLINE;
          else if (strcmp (v, "pipe") == 0)
            cfg->tap_mode = TAP_MODE_PIPE;
          else
            {
              cfg_ln_err (path, line_no, "invalid tap_mode: %s", v);
              goto out;
            }
        }
      else if (strcmp (k, "auth") == 0)
        {
          if (strcmp (v, "ibs") == 0)
            cfg->auth_ibs = true;
          else if (strcmp (v, "psk") == 0)
            cfg->auth_ibs = false;
          else
            {
              cfg_ln_err (path, line_no, "invalid auth mode: %s", v);
              goto out;
            }
        }
    }
  if (!(sec_seen & (1U << SEC_COMMON)))
    {
      fprintf (stderr, "config: %s: missing section: [common]\n", path);
      goto out;
    }
  for (size_t i = 0; i < sizeof (common_keys) / sizeof (common_keys[0]); i++)
    {
      if (!(seen_common & (1U << i)))
        {
          fprintf (stderr, "config: %s: missing key: %s\n", path,
                   common_keys[i]);
          goto out;
        }
    }
  if ((sec_seen & (1U << SEC_PSK)) && seen_psk == 0)
    {
      fprintf (stderr, "config: %s: missing key: key\n", path);
      goto out;
    }
  if (sec_seen & (1U << SEC_IBS))
    {
      for (size_t i = 0; i < sizeof (ibs_keys) / sizeof (ibs_keys[0]); i++)
        {
          if (!(seen_ibs & (1U << i)))
            {
              fprintf (stderr, "config: %s: missing key: %s\n", path,
                       ibs_keys[i]);
              goto out;
            }
        }
    }
  if (cfg->auth_ibs && !(sec_seen & (1U << SEC_IBS)))
    {
      fprintf (stderr, "config: %s: auth = ibs requires section [ibs]\n",
               path);
      goto out;
    }
  if (!cfg->auth_ibs && !(sec_seen & (1U << SEC_PSK)))
    {
      fprintf (stderr, "config: %s: auth = psk requires section [psk]\n",
               path);
      goto out;
    }
  rc = 0;
out:
  free (line);
  fclose (fp);
  if (rc != 0)
    cfg_free (cfg);
  return rc;
}
