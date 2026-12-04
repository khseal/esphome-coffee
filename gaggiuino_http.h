#pragma once
// GET к Gaggiuino без отдельной задачи и без esp_http_client.
// Сокет неблокирующий: каждый проход цикла делает один короткий шаг,
// select() к выключенному хосту цикл не держит.

#include "esp_log.h"
#include "esp_timer.h"
#include "lwip/sockets.h"
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>

struct GagHttp {
  int state;  // 0 пусто, 1 идёт запрос, 2 есть ответ, 3 нет соединения
  int phase;  // 1 connect, 2 send, 3 recv
  int status;
  int len;
  bool skipped;
  int fd = -1;
  int64_t deadline_us;
  char req[384];
  int req_len;
  int req_off;
  // самый большой опубликованный профиль — 9334 Б (Leva 9 SINGLE), плюс заголовки HTTP.
  // 16 КБ оставляют запас и не держат отдельный стек задачи
  char buf[16384];
  int buf_len;
};

static GagHttp gag_slot;

inline GagHttp &gag_http() { return gag_slot; }

inline void gag_http_close(GagHttp &g) {
  if (g.fd >= 0) {
    close(g.fd);
    g.fd = -1;
  }
}

inline void gag_http_fail(GagHttp &g) {
  gag_http_close(g);
  g.phase = 0;
  g.len = 0;
  g.buf[0] = 0;
  __atomic_store_n(&g.state, 3, __ATOMIC_RELEASE);
}

inline const char *gag_header_value(const char *headers, int hlen, const char *key) {
  int klen = (int) strlen(key);
  const char *p = headers;
  const char *end = headers + hlen;
  while (p < end) {
    if ((int) (end - p) > klen + 1 && strncasecmp(p, key, klen) == 0 && p[klen] == ':') {
      p += klen + 1;
      while (p < end && (*p == ' ' || *p == '\t'))
        p++;
      return p;
    }
    const char *nl = (const char *) memchr(p, '\n', end - p);
    if (nl == nullptr)
      break;
    p = nl + 1;
  }
  return nullptr;
}

// -1, если цепочка чанков ещё не целая. Буфер не трогается, пока не виден завершающий 0.
inline int gag_dechunk(char *body, int len) {
  int src = 0;
  bool complete = false;
  while (src < len) {
    char *num_end = nullptr;
    long size = strtol(body + src, &num_end, 16);
    if (num_end == body + src || size < 0 || size > len)
      return -1;
    src = (int) (num_end - body);
    while (src < len && body[src] != '\r' && body[src] != '\n')
      src++;
    if (src < len && body[src] == '\r')
      src++;
    if (src >= len || body[src] != '\n')
      return -1;
    src++;
    if (size == 0) {
      complete = true;
      break;
    }
    if (size > len - src)
      return -1;
    src += (int) size;
    if (src < len && body[src] == '\r')
      src++;
    if (src >= len || body[src] != '\n')
      return -1;
    src++;
  }
  if (!complete)
    return -1;

  src = 0;
  int dst = 0;
  while (src < len) {
    char *num_end = nullptr;
    long size = strtol(body + src, &num_end, 16);
    src = (int) (num_end - body);
    while (src < len && body[src] != '\n')
      src++;
    src++;
    if (size == 0) {
      body[dst] = 0;
      return dst;
    }
    memmove(body + dst, body + src, (size_t) size);
    dst += (int) size;
    src += (int) size;
    if (src < len && body[src] == '\r')
      src++;
    if (src < len && body[src] == '\n')
      src++;
  }
  return -1;
}

inline bool gag_http_finish(GagHttp &g, bool peer_closed) {
  g.buf[g.buf_len] = 0;
  char *sep = strstr(g.buf, "\r\n\r\n");
  if (sep == nullptr)
    return false;
  int header_len = (int) (sep - g.buf);
  char *body = sep + 4;
  int have = g.buf_len - (int) (body - g.buf);
  g.status = 0;
  if (strncmp(g.buf, "HTTP/", 5) == 0) {
    const char *sp = strchr(g.buf, ' ');
    if (sp != nullptr)
      g.status = atoi(sp + 1);
  }
  const char *te = gag_header_value(g.buf, header_len, "Transfer-Encoding");
  bool chunked = te != nullptr && strncasecmp(te, "chunked", 7) == 0;
  const char *cl = gag_header_value(g.buf, header_len, "Content-Length");
  int need = cl != nullptr ? atoi(cl) : -1;
  if (chunked) {
    int decoded = gag_dechunk(body, have);
    if (decoded < 0) {
      if (!peer_closed)
        return false;
      gag_http_fail(g);
      return true;
    }
    memmove(g.buf, body, (size_t) decoded);
    g.buf[decoded] = 0;
    g.len = decoded;
  } else if (need >= 0) {
    if (have < need) {
      if (!peer_closed)
        return false;
      gag_http_fail(g);
      return true;
    }
    if (need > (int) sizeof(g.buf) - 1)
      need = (int) sizeof(g.buf) - 1;
    memmove(g.buf, body, (size_t) need);
    g.buf[need] = 0;
    g.len = need;
  } else if (!peer_closed) {
    return false;
  } else {
    if (have < 0)
      have = 0;
    memmove(g.buf, body, (size_t) have);
    g.buf[have] = 0;
    g.len = have;
  }
  gag_http_close(g);
  g.phase = 0;
  __atomic_store_n(&g.state, 2, __ATOMIC_RELEASE);
  return true;
}

inline void gag_http_poll() {
  GagHttp &g = gag_http();
  if (__atomic_load_n(&g.state, __ATOMIC_ACQUIRE) != 1 || g.fd < 0)
    return;
  if (esp_timer_get_time() > g.deadline_us) {
    gag_http_fail(g);
    return;
  }
  if (g.phase == 1) {
    pollfd pfd = {};
    pfd.fd = g.fd;
    pfd.events = POLLOUT;
    int n = poll(&pfd, 1, 0);
    if (n < 0) {
      gag_http_fail(g);
      return;
    }
    if (n == 0)
      return;
    if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
      gag_http_fail(g);
      return;
    }
    int err = 0;
    socklen_t elen = sizeof(err);
    if (getsockopt(g.fd, SOL_SOCKET, SO_ERROR, &err, &elen) < 0 || err != 0) {
      gag_http_fail(g);
      return;
    }
    g.phase = 2;
  }
  if (g.phase == 2) {
    int n = send(g.fd, g.req + g.req_off, g.req_len - g.req_off, 0);
    if (n < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK)
        return;
      gag_http_fail(g);
      return;
    }
    g.req_off += n;
    if (g.req_off >= g.req_len)
      g.phase = 3;
    return;
  }
  if (g.phase == 3) {
    if (g.buf_len >= (int) sizeof(g.buf) - 1) {
      ESP_LOGW("gaggiuino", "response exceeds %u bytes", (unsigned) sizeof(g.buf));
      gag_http_fail(g);
      return;
    }
    int n = recv(g.fd, g.buf + g.buf_len, sizeof(g.buf) - 1 - g.buf_len, 0);
    if (n > 0) {
      g.buf_len += n;
      g.buf[g.buf_len] = 0;
      gag_http_finish(g, false);
      return;
    }
    if (n == 0) {
      if (!gag_http_finish(g, true))
        gag_http_fail(g);
      return;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK)
      return;
    gag_http_fail(g);
  }
}

// false, если предыдущий запрос ещё не закончился
inline bool gag_http_start(const char *url) {
  GagHttp &g = gag_http();
  if (__atomic_load_n(&g.state, __ATOMIC_ACQUIRE) == 1) {
    g.skipped = true;
    return false;
  }
  g.skipped = false;
  gag_http_close(g);
  g.status = 0;
  g.len = 0;
  g.buf_len = 0;
  g.buf[0] = 0;
  g.req_off = 0;
  g.phase = 0;
  if (strncmp(url, "http://", 7) != 0) {
    __atomic_store_n(&g.state, 3, __ATOMIC_RELEASE);
    return true;
  }
  const char *p = url + 7;
  const char *slash = strchr(p, '/');
  const char *colon = strchr(p, ':');
  if (colon != nullptr && slash != nullptr && colon > slash)
    colon = nullptr;
  int host_len = slash != nullptr ? (int) (slash - p) : (int) strlen(p);
  if (colon != nullptr)
    host_len = (int) (colon - p);
  if (host_len <= 0 || host_len >= 64) {
    __atomic_store_n(&g.state, 3, __ATOMIC_RELEASE);
    return true;
  }
  char host[64];
  memcpy(host, p, (size_t) host_len);
  host[host_len] = 0;
  int port = colon != nullptr ? atoi(colon + 1) : 80;
  const char *path = slash != nullptr ? slash : "/";
  int req_len = snprintf(g.req, sizeof(g.req),
                         "GET %s HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n", path, host);
  if (req_len <= 0 || req_len >= (int) sizeof(g.req)) {
    __atomic_store_n(&g.state, 3, __ATOMIC_RELEASE);
    return true;
  }
  g.req_len = req_len;
  // реле кофеварки восстанавливается в setup() раньше Wi-Fi: lwip ещё без замка ядра,
  // и lwip_socket падает на assert в xQueueSemaphoreTake
  if (!esphome::network::is_connected()) {
    __atomic_store_n(&g.state, 3, __ATOMIC_RELEASE);
    return true;
  }
  int fd = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (fd < 0) {
    __atomic_store_n(&g.state, 3, __ATOMIC_RELEASE);
    return true;
  }
  int nb = 1;
  ioctl(fd, FIONBIO, &nb);
  sockaddr_in addr = {};
  addr.sin_family = AF_INET;
  addr.sin_port = htons((uint16_t) port);
  if (inet_aton(host, &addr.sin_addr) == 0) {
    close(fd);
    __atomic_store_n(&g.state, 3, __ATOMIC_RELEASE);
    return true;
  }
  g.fd = fd;
  g.deadline_us = esp_timer_get_time() + 3000000;
  __atomic_store_n(&g.state, 1, __ATOMIC_RELEASE);
  int rc = connect(fd, (sockaddr *) &addr, sizeof(addr));
  if (rc == 0)
    g.phase = 2;
  else if (errno == EINPROGRESS)
    g.phase = 1;
  else {
    gag_http_fail(g);
    return true;
  }
  return true;
}

inline bool gag_http_skipped() { return gag_http().skipped; }

inline bool gag_http_ready() {
  int state = __atomic_load_n(&gag_http().state, __ATOMIC_ACQUIRE);
  return state == 2 || state == 3;
}

inline bool gag_http_connected() {
  return __atomic_load_n(&gag_http().state, __ATOMIC_ACQUIRE) == 2;
}

inline int gag_http_status() { return gag_http().status; }

inline const char *gag_http_body() { return gag_http().buf; }

inline char *gag_http_body_mut() { return gag_http().buf; }

inline int gag_http_len() { return gag_http().len; }
