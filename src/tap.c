#include "tap.h"
#include "config.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_addr.h>
#include <linux/if_tun.h>
#include <net/if.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>
#ifndef TUNSETIFF
#define TUNSETIFF 0x400454caU
#endif
#ifndef TUNSETSNDBUF
#define TUNSETSNDBUF 0x400454d4U
#endif
#ifndef SIOCSIFTXQLEN
#define SIOCSIFTXQLEN 0x8943U
#endif
#ifndef SIOCGIFHWADDR
#define SIOCGIFHWADDR 0x8927U
#endif
#define IFF_TAP 0x0002
#define IFF_NO_PI 0x1000
#define IFF_VNET_HDR 0x4000
#define TAP_TXQ_LEN 1024
#define TAP_SND_BUF (4 * 1024 * 1024)
#ifndef ETH_P_IPV6
#define ETH_P_IPV6 0x86ddU
#endif
#ifndef ETH_P_IP
#define ETH_P_IP 0x0800U
#endif
#define ICMP6_T_NS 135
#define ICMP6_T_NA 136
#define V6_NX_ICMP6 58
#define V6_HDR_LEN 40
#define NA_F_SOL 0x40
#define NA_F_OVR 0x20
#define ICMP6_OPT_TLL 2

static TapCaps g_tap_caps;

#define TAP_TXQ_CAP 256U
#define TAP_TXQ_BYTES_MAX (16U * 1024U * 1024U)

typedef struct
{
  uint8_t *data;
  size_t len;
} TapTxEnt;

static TapTxEnt g_tap_txq[TAP_TXQ_CAP];
static uint32_t g_tap_tx_head;
static uint32_t g_tap_tx_cnt;
static size_t g_tap_tx_bytes;

static bool
tap_tx_enqueue (const struct iovec *iov, int iov_cnt, size_t len)
{
  if (g_tap_tx_cnt >= TAP_TXQ_CAP || len > TAP_TXQ_BYTES_MAX - g_tap_tx_bytes)
    return false;
  uint8_t *data = malloc (len);
  if (!data)
    return false;
  size_t off = 0;
  for (int i = 0; i < iov_cnt; i++)
    {
      memcpy (data + off, iov[i].iov_base, iov[i].iov_len);
      off += iov[i].iov_len;
    }
  uint32_t idx = (g_tap_tx_head + g_tap_tx_cnt) % TAP_TXQ_CAP;
  g_tap_txq[idx].data = data;
  g_tap_txq[idx].len = len;
  g_tap_tx_cnt++;
  g_tap_tx_bytes += len;
  return true;
}

bool
tap_tx_pending (void)
{
  return g_tap_tx_cnt != 0;
}

bool
tap_tx_flush (int fd)
{
  while (g_tap_tx_cnt != 0)
    {
      TapTxEnt *ent = &g_tap_txq[g_tap_tx_head];
      ssize_t n = write (fd, ent->data, ent->len);
      if (n < 0 && errno == EINTR)
        continue;
      if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
        return true;
      if (n < 0 || (size_t)n != ent->len)
        fprintf (stderr, "tap: queued packet write failed errno=%d\n", errno);
      free (ent->data);
      g_tap_tx_bytes -= ent->len;
      memset (ent, 0, sizeof (*ent));
      g_tap_tx_head = (g_tap_tx_head + 1U) % TAP_TXQ_CAP;
      g_tap_tx_cnt--;
    }
  return false;
}

bool
tap_writev_all (int fd, const struct iovec *iov, int iov_cnt)
{
  if (fd < 0 || !iov || iov_cnt <= 0)
    return false;

  size_t expected = 0;
  for (int i = 0; i < iov_cnt; i++)
    expected += iov[i].iov_len;
  if (expected <= 0)
    return false;
  if (tap_tx_pending () && tap_tx_flush (fd))
    return tap_tx_enqueue (iov, iov_cnt, expected);

  for (;;)
    {
      ssize_t n = writev (fd, iov, iov_cnt);
      if (n >= 0 && (size_t)n == expected)
        return true;
      if (n >= 0)
        return false;
      if (errno == EINTR)
        continue;
      if (errno != EAGAIN && errno != EWOULDBLOCK)
        return false;
      if (tap_tx_enqueue (iov, iov_cnt, expected))
        return true;
      errno = ENOBUFS;
      return false;
    }
}

static int
tap_ip_run (char *const argv[], const char *what, const char *name,
            char *out, size_t out_cap)
{
  int pipefd[2] = { -1, -1 };
  if (out && pipe (pipefd) != 0)
    return -1;
  pid_t pid = fork ();
  if (pid < 0)
    {
      if (pipefd[0] >= 0)
        {
          close (pipefd[0]);
          close (pipefd[1]);
        }
      return -1;
    }
  if (pid == 0)
    {
      if (out)
        {
          close (pipefd[0]);
          if (dup2 (pipefd[1], STDOUT_FILENO) < 0)
            _exit (127);
          close (pipefd[1]);
        }
      execvp (argv[0], argv);
      _exit (127);
    }
  if (out)
    {
      close (pipefd[1]);
      size_t used = 0;
      ssize_t r;
      char buf[256];
      while ((r = read (pipefd[0], buf, sizeof (buf))) > 0)
        {
          if (out_cap > 0 && used < out_cap - 1)
            {
              size_t take = (size_t)r;
              if (take > out_cap - 1 - used)
                take = out_cap - 1 - used;
              memcpy (out + used, buf, take);
              used += take;
            }
        }
      close (pipefd[0]);
      if (out_cap > 0)
        out[used] = '\0';
    }
  int status = 0;
  if (waitpid (pid, &status, 0) < 0)
    return -1;
  if (WIFEXITED (status) && WEXITSTATUS (status) == 0)
    return 0;
  if (what)
    {
      if (WIFEXITED (status))
        fprintf (stderr, "tap: %s failed for %s (exit=%d)\n", what, name,
                 WEXITSTATUS (status));
      else
        fprintf (stderr, "tap: %s failed for %s\n", what, name);
    }
  return -1;
}

static int
tap_txq_set (const char *name)
{
  int sock = socket (AF_INET, SOCK_DGRAM, 0);
  if (sock < 0)
    return -1;
  struct ifreq q;
  memset (&q, 0, sizeof (q));
  strncpy (q.ifr_name, name, IFNAMSIZ - 1);
  q.ifr_qlen = TAP_TXQ_LEN;
  int rc = ioctl (sock, SIOCSIFTXQLEN, &q);
  if (rc < 0)
    perror ("tap: ioctl(SIOCSIFTXQLEN) failed");
  close (sock);
  return rc < 0 ? -1 : 0;
}

const TapCaps *
tap_caps (void)
{
  return &g_tap_caps;
}

static int
tap_down_flush (const char *name)
{
  char *down_argv[]
      = { "ip", "link", "set", "dev", (char *)name, "down", NULL };
  if (tap_ip_run (down_argv, "set link down", name, NULL, 0) != 0)
    return -1;
  char *flush_argv[] = { "ip",  "-6",   "addr", "flush", "dev",
                         (char *)name, "scope", "link", NULL };
  return tap_ip_run (flush_argv, "flush addresses", name, NULL, 0);
}

void
tap_stl_rm (const char *name)
{
  unsigned int ifidx = if_nametoindex (name);
  if (ifidx == 0)
    return;
  FILE *f = fopen ("/proc/net/if_inet6", "r");
  if (!f)
    return;
  bool stale = false;
  char line[160];
  while (fgets (line, sizeof (line), f))
    {
      unsigned int idx = 0, plen = 0, scope = 0, flags = 0;
      if (sscanf (line, "%*s %x %x %x %x", &idx, &plen, &scope, &flags)
          != 4)
        continue;
      if (idx != ifidx)
        continue;
      if (flags & (IFA_F_TENTATIVE | IFA_F_DADFAILED))
        stale = true;
    }
  fclose (f);
  if (!stale)
    return;
  (void)tap_down_flush (name);
}

void
tap_iface_cleanup (const char *name)
{
  if (!name || !name[0] || if_nametoindex (name) == 0)
    return;
  char *del_argv[] = { "ip", "link", "del", "dev", (char *)name, NULL };
  (void)tap_down_flush (name);
  (void)tap_ip_run (del_argv, "delete link", name, NULL, 0);
}

int
tap_init (const char *name)
{
  int fd = open ("/dev/net/tun", O_RDWR);
  if (fd < 0)
    return -1;
  struct ifreq ifr;
  memset (&ifr, 0, sizeof (ifr));
  strncpy (ifr.ifr_name, name, IFNAMSIZ - 1);
  ifr.ifr_flags = IFF_TAP | IFF_NO_PI | IFF_VNET_HDR;
  if (ioctl (fd, TUNSETIFF, &ifr) < 0)
    {
      perror ("tap: ioctl(TUNSETIFF) failed");
      close (fd);
      return -1;
    }
  {
    int vnet_hdr_sz = 10;
    if (ioctl (fd, TUNSETVNETHDRSZ, &vnet_hdr_sz) < 0)
      {
        perror ("tap: ioctl(TUNSETVNETHDRSZ) failed");
        close (fd);
        return -1;
      }
    int tcp_offload = TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 | TUN_F_TSO_ECN;
    int udp_offload = TUN_F_UFO | TUN_F_USO4 | TUN_F_USO6;
    int offload = tcp_offload | udp_offload;
    memset (&g_tap_caps, 0, sizeof (g_tap_caps));
    if (ioctl (fd, TUNSETOFFLOAD, offload) == 0)
      {
        g_tap_caps.tcp_gso = true;
        g_tap_caps.udp_gso = true;
      }
    else if (ioctl (fd, TUNSETOFFLOAD, tcp_offload) == 0)
      {
        g_tap_caps.tcp_gso = true;
        fprintf (stderr,
                 "tap: UDP segmentation offload unavailable; "
                 "software segmentation is the UDP write path\n");
      }
    else
      {
        fprintf (stderr,
                 "tap: no segmentation offload available; "
                 "software segmentation is the write path\n");
      }
  }
  {
    int sndbuf = TAP_SND_BUF;
    if (ioctl (fd, TUNSETSNDBUF, &sndbuf) == 0)
      g_tap_caps.sndbuf_ok = true;
    else
      perror ("tap: ioctl(TUNSETSNDBUF) failed");
  }
  g_tap_caps.txq_ok = tap_txq_set (name) == 0;
  int flags = fcntl (fd, F_GETFL, 0);
  if (flags >= 0)
    fcntl (fd, F_SETFL, flags | O_NONBLOCK);
  return fd;
}

static int
tap_mac_read (const char *name, uint8_t mac[6])
{
  int sock = socket (AF_INET, SOCK_DGRAM, 0);
  if (sock < 0)
    return -1;
  struct ifreq r;
  memset (&r, 0, sizeof (r));
  strncpy (r.ifr_name, name, IFNAMSIZ - 1);
  int rc = ioctl (sock, SIOCGIFHWADDR, &r);
  if (rc == 0)
    memcpy (mac, r.ifr_hwaddr.sa_data, 6);
  close (sock);
  return rc < 0 ? -1 : 0;
}

int
tap_link_up (const char *name)
{
  char *up_argv[] = { "ip", "link", "set", "dev", (char *)name, "up", NULL };
  return tap_ip_run (up_argv, "set link up", name, NULL, 0);
}

int
tap_setup (const Cfg *cfg)
{
  const char *name = cfg->ifname;
  char mac_str[24];
  snprintf (mac_str, sizeof (mac_str), "%02x:%02x:%02x:%02x:%02x:%02x",
            cfg->mac[0], cfg->mac[1], cfg->mac[2], cfg->mac[3], cfg->mac[4],
            cfg->mac[5]);
  char *addr_argv[] = { "ip",   "link", "set",     "dev",
                        (char *)name, "address", mac_str, NULL };
  if (tap_ip_run (addr_argv, "set address", name, NULL, 0) != 0)
    return -1;
  {
    char *settle_argv[] = { "udevadm", "settle", NULL };
    (void)tap_ip_run (settle_argv, NULL, name, NULL, 0);
  }
  {
    uint8_t cur[6];
    if (tap_mac_read (name, cur) != 0)
      return -1;
    if (memcmp (cur, cfg->mac, 6) != 0)
      {
        if (tap_ip_run (addr_argv, "set address", name, NULL, 0) != 0)
          return -1;
        if (tap_mac_read (name, cur) != 0 || memcmp (cur, cfg->mac, 6) != 0)
          {
            fprintf (stderr,
                     "tap: mac of %s is not the configured value\n", name);
            return -1;
          }
      }
  }
  char *mc_argv[] = { "ip",   "link",      "set", "dev",
                      (char *)name, "multicast", "on",  NULL };
  if (tap_ip_run (mc_argv, "enable multicast", name, NULL, 0) != 0)
    return -1;
  const char *agm = cfg->addrgenmode[0] ? cfg->addrgenmode : "eui64";
  char *ag_argv[] = { "ip",   "link", "set",        "dev",
                      (char *)name, "addrgenmode", (char *)agm, NULL };
  if (tap_ip_run (ag_argv, "set addrgenmode", name, NULL, 0) != 0)
    return -1;
  for (size_t i = 0; i < cfg->addr_cnt; i++)
    {
      char *add_argv[] = { "ip", "addr", "add", cfg->addr_arr[i].cidr,
                           "dev", (char *)name, NULL };
      if (tap_ip_run (add_argv, "add address", name, NULL, 0) != 0)
        return -1;
    }
  return 0;
}

int
tap_mtu_set (const char *name, uint16_t mtu)
{
  if (!name)
    return -1;
  if (mtu < CFG_MTU_MIN || mtu > CFG_MTU_MAX)
    return -1;
  char mtu_str[16];
  snprintf (mtu_str, sizeof (mtu_str), "%u", (unsigned)mtu);
  char *mtu_argv[] = { "ip",   "link", "set", "dev",
                       (char *)name, "mtu",  mtu_str, NULL };
  return tap_ip_run (mtu_argv, "set mtu", name, NULL, 0);
}
