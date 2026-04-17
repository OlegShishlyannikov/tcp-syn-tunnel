/*
 * syntunserver.c - VPN over SYN flood tunnel
 * Build: gcc -o syntunserver syntunserver.c -lpthread
 * Run: sudo ./syntunserver <my_ip> <port>
 */

#include "tun_common.h"
#include <stdarg.h>

#define TUN_SERVER_IP "10.99.0.1"
#define TUN_SUBNET "10.99.0.0/24"
#define TUN_MTU 1400
#define MAX_CLIENTS 253

struct client {
  uint32_t ext_ip;
  uint16_t ext_port;
  uint32_t tun_ip;
  uint8_t slot_id;
  int active;
  struct assembler asmb;
  uint32_t msg_id;
  uint32_t tcp_seq;
  struct timeval last_seen;
};

// States
static char g_tun_name[IFNAMSIZ];
static int g_tun_fd;
static int g_send_sock;
static int g_recv_sock;
static uint32_t g_my_ip_raw;
static uint16_t g_my_port;

static struct client g_clients[MAX_CLIENTS];
static int g_n_clients = 0;
static pthread_mutex_t g_clients_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_send_mu = PTHREAD_MUTEX_INITIALIZER;

static struct client *client_find(uint32_t ext_ip, uint16_t ext_port);
static struct client *client_find_by_tun_ip(uint32_t tun_ip);
static struct client *client_add(uint32_t ext_ip, uint16_t ext_port);
static void tunnel_send_to(struct client *c, const uint8_t *pkt, int pkt_len);
static void *tun_reader(void *arg);
static void *tunnel_reader(void *arg);

static struct client *client_find(uint32_t ext_ip, uint16_t ext_port) {
  for (int i = 0; i < g_n_clients; i++) {
    if (g_clients[i].active && g_clients[i].ext_ip == ext_ip && g_clients[i].ext_port == ext_port) {
      return &g_clients[i];
    }
  }

  return NULL;
}

static struct client *client_find_by_tun_ip(uint32_t tun_ip) {
  for (int i = 0; i < g_n_clients; i++) {
    if (g_clients[i].active && g_clients[i].tun_ip == tun_ip) {
      return &g_clients[i];
    }
  }

  return NULL;
}

static struct client *client_add(uint32_t ext_ip, uint16_t ext_port) {
  if (g_n_clients >= MAX_CLIENTS) {
    return NULL;
  }

  struct client *c = &g_clients[g_n_clients];
  memset(c, 0, sizeof(*c));

  c->ext_ip = ext_ip;
  c->ext_port = ext_port;
  c->slot_id = g_n_clients + 2; /* .2, .3, .4, ... */
  c->active = 1;
  c->msg_id = 1;
  c->tcp_seq = 1;
  asm_init(&c->asmb);
  gettimeofday(&c->last_seen, NULL);

  uint8_t ip4[4] = {10, 99, 0, c->slot_id};
  memcpy(&c->tun_ip, ip4, 4);

  char cmd[256];
  char tun_ip_str[INET_ADDRSTRLEN];
  inet_ntop(AF_INET, &c->tun_ip, tun_ip_str, sizeof(tun_ip_str));
  snprintf(cmd, sizeof(cmd), "ip route add %s dev %s", tun_ip_str, g_tun_name);
  system(cmd);

  g_n_clients++;

  char ext_str[INET_ADDRSTRLEN];
  inet_ntop(AF_INET, &ext_ip, ext_str, sizeof(ext_str));
  tlog("[+] New client #%d: %s:%u -> %s", c->slot_id, ext_str, ext_port, tun_ip_str);

  return c;
}

static void tunnel_send_to(struct client *c, const uint8_t *pkt, int pkt_len) {
  uint32_t mid = c->msg_id++;
  int offset = 0;
  uint16_t fidx = 0;

  pthread_mutex_lock(&g_send_mu);

  while (offset < pkt_len) {
    int chunk = pkt_len - offset;
    if (chunk > FRAG_SIZE)
      chunk = FRAG_SIZE;
    int is_last = (offset + chunk >= pkt_len);

    struct tun_hdr th = {
        .magic = htonl(MAGIC),
        .msg_id = htonl(mid),
        .frag_idx = htons(fidx),
        .data_len = htons(chunk),
        .flags = FLAG_DATA | (is_last ? FLAG_END : 0),
    };

    raw_send_syn(g_send_sock, g_my_ip_raw, c->ext_ip, g_my_port, c->ext_port, c->tcp_seq++, 1, /* SYN-ACK */
                 &th, pkt + offset, chunk);

    offset += chunk;
    fidx++;
  }

  pthread_mutex_unlock(&g_send_mu);
}

static void *tun_reader(void *arg) {
  (void)arg;
  uint8_t buf[MAX_PKT];

  tlog("tun reader запущен (%s)", g_tun_name);

  while (1) {
    int n = read(g_tun_fd, buf, sizeof(buf));
    if (n < 0) {
      if (errno == EINTR)
        continue;
      perror("read tun");
      break;
    }
    if (n < (int)sizeof(struct iphdr))
      continue;

    struct iphdr *ip = (struct iphdr *)buf;

    /* Определяем клиента по dst IP пакета */
    pthread_mutex_lock(&g_clients_mu);
    struct client *c = client_find_by_tun_ip(ip->daddr);
    pthread_mutex_unlock(&g_clients_mu);

    if (!c)
      continue; /* неизвестный dst — дропаем */

    tunnel_send_to(c, buf, n);
  }
  return NULL;
}

static void *tunnel_reader(void *arg) {
  (void)arg;
  uint8_t raw[65536];
  uint8_t pkt_buf[MAX_PKT];

  tlog("tunnel reader is running, port %u", g_my_port);

  while (1) {
    int n = recv(g_recv_sock, raw, sizeof(raw), 0);
    if (n < 0) {
      continue;
    }

    struct iphdr *ip = (struct iphdr *)raw;
    if (ip->protocol != IPPROTO_TCP)
      continue;

    int ip_hlen = ip->ihl * 4;
    struct tcphdr *tcp = (struct tcphdr *)(raw + ip_hlen);

    if (!tcp->syn || tcp->ack) {
      continue;
    }

    if (ntohs(tcp->dest) != g_my_port) {
      continue;
    }

    int total_hdr = ip_hlen + tcp->doff * 4;
    int left = n - total_hdr;
    if (left < (int)sizeof(struct tun_hdr)) {
      continue;
    }

    struct tun_hdr *th = (struct tun_hdr *)(raw + total_hdr);
    if (ntohl(th->magic) != MAGIC) {
      continue;
    }

    uint8_t *data = (uint8_t *)(th + 1);
    uint32_t src_ip = ip->saddr;
    uint16_t src_port = ntohs(tcp->source);

    pthread_mutex_lock(&g_clients_mu);
    struct client *c = client_find(src_ip, src_port);
    if (!c) {
      c = client_add(src_ip, src_port);
    }

    pthread_mutex_unlock(&g_clients_mu);

    if (!c) {
      continue; /* Number of clients is limited */
    }

    gettimeofday(&c->last_seen, NULL);

    /* HELLO — клиент запрашивает IP */
    if (th->flags & FLAG_HELLO) {
      /* Отправляем назначенный IP */
      struct tun_hdr ath = {
          .magic = htonl(MAGIC),
          .msg_id = htonl(c->msg_id++),
          .frag_idx = 0,
          .data_len = htons(4),
          .flags = FLAG_ASSIGN | FLAG_DATA | FLAG_END,
      };
      raw_send_syn(g_send_sock, g_my_ip_raw, c->ext_ip, g_my_port, c->ext_port, c->tcp_seq++, 1, &ath,
                   (uint8_t *)&c->tun_ip, 4);

      char ip_str[INET_ADDRSTRLEN];
      inet_ntop(AF_INET, &c->tun_ip, ip_str, sizeof(ip_str));
      tlog("[#%d] HELLO → ASSIGN %s", c->slot_id, ip_str);
      continue;
    }

    struct pkt_slot *slot = asm_feed(&c->asmb, th, data);
    if (!slot) {
      continue;
    }

    int plen = asm_flatten(slot, pkt_buf, sizeof(pkt_buf));
    if (plen < (int)sizeof(struct iphdr)) {
      slot->n_frags = 0;
      continue;
    }

    struct iphdr *inner = (struct iphdr *)pkt_buf;

    /* Swap src IP to tunnel client IP */
    inner->saddr = c->tun_ip;
    inner->check = 0;
    inner->check = ip_cksum(inner, inner->ihl * 4);

    char s_str[INET_ADDRSTRLEN], d_str[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &inner->saddr, s_str, sizeof(s_str));
    inet_ntop(AF_INET, &inner->daddr, d_str, sizeof(d_str));
    tlog("[#%d] -> TUN src=%s dst=%s len=%d", c->slot_id, s_str, d_str, plen);

    int w = write(g_tun_fd, pkt_buf, plen);
    if (w < 0) {
      perror("write tun");
    }

    slot->n_frags = 0;
  }

  return NULL;
}

int main(int argc, char *argv[]) {
  if (argc < 3) {
    fprintf(stderr, "Usage: sudo ./syntunserver <my_ip> <port>\n");
    return 1;
  }

  g_my_ip_raw = inet_addr(argv[1]);
  g_my_port = atoi(argv[2]);

  tlog("--- SYNtun VPN server ---");
  tlog("Listening %s:%u", argv[1], g_my_port, MAX_CLIENTS);

  /* DROP only RST packets - connection will not be closed */
  char cmd[256];
  snprintf(cmd, sizeof(cmd), "iptables -I OUTPUT 1 -p tcp --tcp-flags RST RST --sport %d -j DROP", g_my_port);
  system(cmd);

  /* Get default route interface */
  char wan_if[IFNAMSIZ] = "eth0";

  {
    FILE *f = popen("ip -o route get 8.8.8.8 2>/dev/null", "r");
    if (f) {
      char buf[256];

      if (fgets(buf, sizeof(buf), f)) {
        char *p = strstr(buf, "dev ");
        if (p) {
          p += 4;
          int i = 0;

          while (*p && *p != ' ' && i < IFNAMSIZ - 1) {
            wan_if[i++] = *p++;
          }

          wan_if[i] = '\0';
        }
      }

      pclose(f);
    }
  }

  snprintf(cmd, sizeof(cmd), "iptables -t nat -A POSTROUTING -s %s -o %s -j MASQUERADE", TUN_SUBNET, wan_if);
  system(cmd);

  system("echo 1 > /proc/sys/net/ipv4/ip_forward");
  tlog("NAT and IP forwarding is on (%s -> %s)", TUN_SUBNET, wan_if);

  g_tun_fd = tun_alloc("syn_tun%d", g_tun_name, sizeof(g_tun_name));
  if (g_tun_fd < 0) {
    return 1;
  }

  snprintf(cmd, sizeof(cmd), "ip link set %s up mtu %d", g_tun_name, TUN_MTU);
  system(cmd);
  snprintf(cmd, sizeof(cmd), "ip addr add %s/24 dev %s", TUN_SERVER_IP, g_tun_name);
  system(cmd);
  tlog("TUN: %s up, %s/24, mtu=%d", g_tun_name, TUN_SERVER_IP, TUN_MTU);

  /* Raw socks */
  g_recv_sock = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
  if (g_recv_sock < 0) {
    perror("recv socket");
    return 1;
  }

  g_send_sock = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
  if (g_send_sock < 0) {
    perror("send socket");
    return 1;
  }

  int one = 1;
  setsockopt(g_send_sock, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one));

  /* FORWARD rules */
  snprintf(cmd, sizeof(cmd), "iptables -I FORWARD 1 -s %s -j ACCEPT", TUN_SUBNET);
  system(cmd);
  snprintf(cmd, sizeof(cmd), "iptables -I FORWARD 1 -d %s -j ACCEPT", TUN_SUBNET);
  system(cmd);

  /* rp_filter */
  snprintf(cmd, sizeof(cmd), "echo 0 > /proc/sys/net/ipv4/conf/%s/rp_filter", g_tun_name);
  system(cmd);
  system("echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter");

  /* Run threads */
  pthread_t t1, t2;
  pthread_create(&t1, NULL, tun_reader, NULL);
  pthread_create(&t2, NULL, tunnel_reader, NULL);

  tlog("--- Waiting for clients ---");

  pthread_join(t1, NULL);
  pthread_join(t2, NULL);

  return 0;
}
