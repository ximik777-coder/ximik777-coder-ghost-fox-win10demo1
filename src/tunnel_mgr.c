#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "tunnel_mgr.h"
#include "utils.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>

typedef struct vless_info {
    char uuid[256];
    char host[256];
    int port;
    char security[32];
    char sni[256];
    char fp[64];
    char pbk[256];
    char sid[128];
    char spiderx[512];
    char net[32];
    char flow[64];
    char path[512];
    char ws_host[256];
    char service[256];
} vless_info_t;

typedef struct {
    char *s;
    size_t len;
    size_t cap;
} jbuf_t;

typedef struct {
    gf_tunnel_t *tm;
    SOCKET c;
} sock_session_t;

typedef struct {
    SOCKET a;
    SOCKET b;
    int frag;
} gf_relay_t;

static void set_err(char *err, size_t err_cch, const char *msg)
{
    if (err && err_cch > 0)
        snprintf(err, err_cch, "%s", msg);
}

DWORD gf_tunnel_backend_port(gf_mode_t mode)
{
    switch (mode) {
    case GF_MODE_MOB1:
    case GF_MODE_MOB2:
        return GF_BACKEND_SOCKS;
    case GF_MODE_WIFI:
    case GF_MODE_OFF:
    default:
        return 0;
    }
}

const char *gf_engine_name(const gf_tunnel_t *tm)
{
    if (tm->engine_kind == 1)
        return "xray";
    if (tm->engine_kind == 2)
        return "sing-box";
    return "none";
}

void gf_tunnel_set_wifi_endpoint(gf_tunnel_t *tm, const char *host, unsigned short port)
{
    if (host && host[0]) {
        snprintf(tm->wifi_host, sizeof(tm->wifi_host), "%s", host);
        tm->wifi_port = port;
        InterlockedExchange(&tm->last_ping_tick, 0);
    }
}

const char *gf_mode_name(gf_mode_t mode)
{
    switch (mode) {
    case GF_MODE_MOB1:
        return "MOB1";
    case GF_MODE_MOB2:
        return "MOB2";
    case GF_MODE_WIFI:
        return "WIFI";
    case GF_MODE_DPI:
        return "DPI";
    case GF_MODE_OFF:
    default:
        return "OFF";
    }
}

BOOL gf_parse_mode_name(const char *name, gf_mode_t *out)
{
    if (!name || !out)
        return FALSE;
    if (gf_equals_ci(name, "MOB1")) {
        *out = GF_MODE_MOB1;
        return TRUE;
    }
    if (gf_equals_ci(name, "MOB2")) {
        *out = GF_MODE_MOB2;
        return TRUE;
    }
    if (gf_equals_ci(name, "WIFI")) {
        *out = GF_MODE_WIFI;
        return TRUE;
    }
    if (gf_equals_ci(name, "DPI") || gf_equals_ci(name, "FREE")) {
        *out = GF_MODE_DPI;
        return TRUE;
    }
    if (gf_equals_ci(name, "OFF")) {
        *out = GF_MODE_OFF;
        return TRUE;
    }
    return FALSE;
}

/* ---------------- vless:// parsing ---------------- */

static void url_decode(char *s)
{
    char *o = s;
    while (*s) {
        if (s[0] == '%' && s[1] && s[2]) {
            char hex[3];
            long v;
            hex[0] = s[1];
            hex[1] = s[2];
            hex[2] = 0;
            v = strtol(hex, NULL, 16);
            if (v > 0) {
                *o++ = (char)v;
                s += 3;
                continue;
            }
        }
        *o++ = *s++;
    }
    *o = 0;
}

static void copy_field(char *dst, size_t dst_cch, const char *src, size_t n)
{
    size_t k = (n < dst_cch - 1) ? n : dst_cch - 1;
    memcpy(dst, src, k);
    dst[k] = 0;
}

static BOOL parse_vless(const char *uri, vless_info_t *v)
{
    const char *p, *q;
    char hostport[512] = {0};
    char query[4096] = {0};
    char *bracket_open, *colon, *close_br;

    memset(v, 0, sizeof(*v));
    v->port = 443;
    snprintf(v->security, sizeof(v->security), "none");
    snprintf(v->net, sizeof(v->net), "tcp");
    snprintf(v->fp, sizeof(v->fp), "chrome");

    if (!gf_starts_with_ci(uri, "vless://"))
        return FALSE;
    p = uri + 8;

    q = strchr(p, '@');
    if (!q)
        return FALSE;
    copy_field(v->uuid, sizeof(v->uuid), p, (size_t)(q - p));
    gf_trim(v->uuid);
    if (!v->uuid[0])
        return FALSE;
    p = q + 1;

    q = p;
    while (*q && *q != '/' && *q != '?' && *q != '#')
        q++;
    copy_field(hostport, sizeof(hostport), p, (size_t)(q - p));
    p = q;

    q = strchr(p, '?');
    if (q) {
        const char *e = q + 1;
        const char *h = strchr(e, '#');
        copy_field(query, sizeof(query), e, h ? (size_t)(h - e) : strlen(e));
    }

    bracket_open = strchr(hostport, '[');
    if (bracket_open) {
        close_br = strchr(bracket_open, ']');
        if (!close_br)
            return FALSE;
        copy_field(v->host, sizeof(v->host), bracket_open + 1,
                   (size_t)(close_br - bracket_open - 1));
        colon = strchr(close_br, ':');
        if (colon)
            v->port = atoi(colon + 1);
    } else {
        colon = strrchr(hostport, ':');
        if (colon) {
            copy_field(v->host, sizeof(v->host), hostport, (size_t)(colon - hostport));
            v->port = atoi(colon + 1);
        } else {
            copy_field(v->host, sizeof(v->host), hostport, strlen(hostport));
        }
    }
    if (!v->host[0] || v->port <= 0 || v->port > 65535)
        return FALSE;

    {
        char *save = NULL;
        char *pair = strtok_s(query, "&", &save);
        while (pair) {
            char *eq = strchr(pair, '=');
            if (eq) {
                *eq = 0;
                url_decode(eq + 1);
                if (gf_equals_ci(pair, "security"))
                    snprintf(v->security, sizeof(v->security), "%s", eq + 1);
                else if (gf_equals_ci(pair, "sni"))
                    snprintf(v->sni, sizeof(v->sni), "%s", eq + 1);
                else if (gf_equals_ci(pair, "fp"))
                    snprintf(v->fp, sizeof(v->fp), "%s", eq + 1);
                else if (gf_equals_ci(pair, "pbk"))
                    snprintf(v->pbk, sizeof(v->pbk), "%s", eq + 1);
                else if (gf_equals_ci(pair, "sid"))
                    snprintf(v->sid, sizeof(v->sid), "%s", eq + 1);
                else if (gf_equals_ci(pair, "spx"))
                    snprintf(v->spiderx, sizeof(v->spiderx), "%s", eq + 1);
                else if (gf_equals_ci(pair, "type"))
                    snprintf(v->net, sizeof(v->net), "%s", eq + 1);
                else if (gf_equals_ci(pair, "flow"))
                    snprintf(v->flow, sizeof(v->flow), "%s", eq + 1);
                else if (gf_equals_ci(pair, "path"))
                    snprintf(v->path, sizeof(v->path), "%s", eq + 1);
                else if (gf_equals_ci(pair, "serviceName"))
                    snprintf(v->service, sizeof(v->service), "%s", eq + 1);
                else if (gf_equals_ci(pair, "wsHost"))
                    snprintf(v->ws_host, sizeof(v->ws_host), "%s", eq + 1);
            }
            pair = strtok_s(NULL, "&", &save);
        }
    }

    if (!v->sni[0] && strcmp(v->security, "none") != 0)
        snprintf(v->sni, sizeof(v->sni), "%s", v->host);
    if (!v->ws_host[0])
        snprintf(v->ws_host, sizeof(v->ws_host), "%s", v->sni[0] ? v->sni : v->host);
    if (!v->fp[0])
        snprintf(v->fp, sizeof(v->fp), "chrome");
    return TRUE;
}

/* ---------------- JSON config builders ---------------- */

static void jbuf_init(jbuf_t *b)
{
    b->cap = 8192;
    b->len = 0;
    b->s = (char *)malloc(b->cap);
    if (b->s)
        b->s[0] = 0;
}

static void jbuf_puts(jbuf_t *b, const char *s)
{
    size_t n = strlen(s);
    if (!b->s)
        return;
    if (b->len + n + 1 > b->cap) {
        size_t nc = b->cap;
        char *ns;
        while (nc < b->len + n + 1)
            nc *= 2;
        ns = (char *)realloc(b->s, nc);
        if (!ns) {
            free(b->s);
            b->s = NULL;
            return;
        }
        b->s = ns;
        b->cap = nc;
    }
    memcpy(b->s + b->len, s, n + 1);
    b->len += n;
}

static void jbuf_printf(jbuf_t *b, const char *fmt, ...)
{
    char tmp[2048];
    va_list ap;
    int n;
    va_start(ap, fmt);
    n = vsnprintf(tmp, sizeof(tmp) - 1, fmt, ap);
    va_end(ap);
    if (n < 0)
        return;
    if (n >= (int)sizeof(tmp) - 1)
        n = (int)sizeof(tmp) - 1;
    tmp[n] = 0;
    jbuf_puts(b, tmp);
}

static void jbuf_json_str(jbuf_t *b, const char *s)
{
    jbuf_puts(b, "\"");
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') {
            char esc[3];
            esc[0] = '\\';
            esc[1] = (char)c;
            esc[2] = 0;
            jbuf_puts(b, esc);
        } else if (c < 0x20) {
            jbuf_printf(b, "\\u%04x", (unsigned)c);
        } else {
            char one[2];
            one[0] = (char)c;
            one[1] = 0;
            jbuf_puts(b, one);
        }
    }
    jbuf_puts(b, "\"");
}

static BOOL build_xray_config(const vless_info_t *v, unsigned short listen_port, char **out)
{
    jbuf_t b;
    jbuf_init(&b);
    if (!b.s)
        return FALSE;

    jbuf_puts(&b, "{\"log\":{\"loglevel\":\"warning\"},"
                  "\"inbounds\":[{\"listen\":\"127.0.0.1\",\"port\":");
    jbuf_printf(&b, "%u", (unsigned)listen_port);
    jbuf_puts(&b, ",\"protocol\":\"socks\",\"settings\":{\"auth\":\"noauth\",\"udp\":true},"
                  "\"sniffing\":{\"enabled\":true,\"destOverride\":[\"http\",\"tls\"]}}],"
                  "\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":");
    jbuf_json_str(&b, v->host);
    jbuf_printf(&b, ",\"port\":%u,\"users\":[{\"id\":", (unsigned)v->port);
    jbuf_json_str(&b, v->uuid);
    if (v->flow[0]) {
        jbuf_puts(&b, ",\"flow\":");
        jbuf_json_str(&b, v->flow);
    }
    jbuf_puts(&b, "}]},\"streamSettings\":{\"network\":");
    jbuf_json_str(&b, v->net);

    if (gf_equals_ci(v->security, "reality")) {
        jbuf_puts(&b, ",\"security\":\"reality\",\"realitySettings\":{\"show\":false,"
                      "\"fingerprint\":");
        jbuf_json_str(&b, v->fp);
        jbuf_puts(&b, ",\"serverName\":");
        jbuf_json_str(&b, v->sni);
        jbuf_puts(&b, ",\"publicKey\":");
        jbuf_json_str(&b, v->pbk);
        jbuf_puts(&b, ",\"shortId\":");
        jbuf_json_str(&b, v->sid);
        jbuf_puts(&b, ",\"spiderX\":");
        jbuf_json_str(&b, v->spiderx);
        jbuf_puts(&b, "}");
    } else if (gf_equals_ci(v->security, "tls")) {
        jbuf_puts(&b, ",\"security\":\"tls\",\"tlsSettings\":{\"serverName\":");
        jbuf_json_str(&b, v->sni);
        jbuf_puts(&b, ",\"fingerprint\":");
        jbuf_json_str(&b, v->fp);
        jbuf_puts(&b, ",\"allowInsecure\":false}");
    } else {
        jbuf_puts(&b, ",\"security\":\"none\"");
    }

    if (gf_equals_ci(v->net, "ws")) {
        jbuf_puts(&b, ",\"wsSettings\":{\"path\":");
        jbuf_json_str(&b, v->path);
        if (v->ws_host[0]) {
            jbuf_puts(&b, ",\"headers\":{\"Host\":");
            jbuf_json_str(&b, v->ws_host);
            jbuf_puts(&b, "}");
        }
        jbuf_puts(&b, "}");
    } else if (gf_equals_ci(v->net, "grpc")) {
        jbuf_puts(&b, ",\"grpcSettings\":{\"serviceName\":");
        jbuf_json_str(&b, v->service);
        jbuf_puts(&b, "}");
    }

    jbuf_puts(&b, "},\"mux\":{\"enabled\":false}},"
                  "{\"protocol\":\"freedom\",\"tag\":\"direct\",\"settings\":{}}],"
                  "\"routing\":{\"domainStrategy\":\"AsIs\",\"rules\":"
                  "[{\"type\":\"field\",\"ip\":[\"geoip:private\"],\"outboundTag\":\"direct\"}]}}");

    if (!b.s) {
        *out = NULL;
        return FALSE;
    }
    *out = b.s;
    return TRUE;
}

static BOOL build_singbox_config(const vless_info_t *v, unsigned short listen_port, char **out)
{
    jbuf_t b;
    jbuf_init(&b);
    if (!b.s)
        return FALSE;

    jbuf_puts(&b, "{\"log\":{\"level\":\"warn\",\"timestamp\":true},"
                  "\"inbounds\":[{\"type\":\"socks\",\"tag\":\"socks-in\","
                  "\"listen\":\"127.0.0.1\",\"listen_port\":");
    jbuf_printf(&b, "%u", (unsigned)listen_port);
    jbuf_puts(&b, ",\"sniff\":true,\"sniff_override_destination\":false}],"
                  "\"outbounds\":[{\"type\":\"vless\",\"tag\":\"proxy\",\"server\":");
    jbuf_json_str(&b, v->host);
    jbuf_printf(&b, ",\"server_port\":%u,\"uuid\":", (unsigned)v->port);
    jbuf_json_str(&b, v->uuid);
    if (v->flow[0]) {
        jbuf_puts(&b, ",\"flow\":");
        jbuf_json_str(&b, v->flow);
    }
    if (!gf_equals_ci(v->security, "none")) {
        jbuf_puts(&b, ",\"tls\":{\"enabled\":true,\"server_name\":");
        jbuf_json_str(&b, v->sni);
        jbuf_puts(&b, ",\"utls\":{\"enabled\":true,\"fingerprint\":");
        jbuf_json_str(&b, v->fp);
        jbuf_puts(&b, "}");
        if (gf_equals_ci(v->security, "reality")) {
            jbuf_puts(&b, ",\"reality\":{\"enabled\":true,\"public_key\":");
            jbuf_json_str(&b, v->pbk);
            jbuf_puts(&b, ",\"short_id\":");
            jbuf_json_str(&b, v->sid);
            jbuf_puts(&b, "}");
        }
        jbuf_puts(&b, "}");
    }
    jbuf_puts(&b, ",\"packet_encoding\":\"xudp\"},{\"type\":\"direct\",\"tag\":\"direct\"}],"
                  "\"route\":{\"rules\":[{\"ip_is_private\":true,\"outbound\":\"direct\"}],"
                  "\"final\":\"proxy\"}}");

    if (!b.s) {
        *out = NULL;
        return FALSE;
    }
    *out = b.s;
    return TRUE;
}

BOOL gf_tunnel_write_configs(gf_tunnel_t *tm, char *err, size_t err_cch)
{
    vless_info_t v;
    wchar_t p1[GF_MAX_PATH], p2[GF_MAX_PATH];
    char *c1 = NULL, *c2 = NULL;
    BOOL ok;

    if (!tm->has_key) {
        set_err(err, err_cch, "no vless:// key imported");
        return FALSE;
    }
    if (!parse_vless(tm->vless_key, &v)) {
        set_err(err, err_cch, "invalid vless:// uri");
        return FALSE;
    }

    if (tm->engine_kind == 1) {
        if (!build_xray_config(&v, GF_BACKEND_SOCKS, &c1) ||
            !build_xray_config(&v, GF_BACKEND_SOCKS, &c2)) {
            free(c1);
            free(c2);
            set_err(err, err_cch, "out of memory");
            return FALSE;
        }
    } else if (tm->engine_kind == 2) {
        if (!build_singbox_config(&v, GF_BACKEND_SOCKS, &c1) ||
            !build_singbox_config(&v, GF_BACKEND_SOCKS, &c2)) {
            free(c1);
            free(c2);
            set_err(err, err_cch, "out of memory");
            return FALSE;
        }
    } else {
        set_err(err, err_cch, "tunnel engine not found (dpi\\xray.exe or dpi\\sing-box.exe)");
        return FALSE;
    }

    gf_path_join(p1, GF_MAX_PATH, tm->dpi_dir, L"mob1.json");
    gf_path_join(p2, GF_MAX_PATH, tm->dpi_dir, L"mob2.json");
    ok = gf_write_file_utf8(p1, c1, strlen(c1)) && gf_write_file_utf8(p2, c2, strlen(c2));
    free(c1);
    free(c2);
    if (!ok)
        set_err(err, err_cch, "failed to write config json into dpi\\");
    return ok;
}

BOOL gf_tunnel_set_key(gf_tunnel_t *tm, const char *vless_uri)
{
    wchar_t kp[GF_MAX_PATH];
    char *trimmed;

    if (!vless_uri || !gf_starts_with_ci(vless_uri, "vless://"))
        return FALSE;
    trimmed = gf_strdup(vless_uri);
    if (!trimmed)
        return FALSE;
    gf_trim(trimmed);
    snprintf(tm->vless_key, sizeof(tm->vless_key), "%s", trimmed);
    free(trimmed);
    tm->has_key = TRUE;

    gf_path_join(kp, GF_MAX_PATH, tm->dpi_dir, L"key.txt");
    gf_write_file_utf8(kp, tm->vless_key, strlen(tm->vless_key));
    return TRUE;
}

void gf_tunnel_clear_key(gf_tunnel_t *tm)
{
    wchar_t kp[GF_MAX_PATH], c1[GF_MAX_PATH], c2[GF_MAX_PATH];

    tm->has_key = FALSE;
    tm->vless_key[0] = 0;
    gf_path_join(kp, GF_MAX_PATH, tm->dpi_dir, L"key.txt");
    gf_path_join(c1, GF_MAX_PATH, tm->dpi_dir, L"mob1.json");
    gf_path_join(c2, GF_MAX_PATH, tm->dpi_dir, L"mob2.json");
    gf_secure_delete(kp);
    gf_secure_delete(c1);
    gf_secure_delete(c2);
}

static void gf_tunnel_persist_mode(gf_tunnel_t *tm)
{
    wchar_t mp[GF_MAX_PATH];
    char name[16];
    gf_path_join(mp, GF_MAX_PATH, tm->dpi_dir, L"mode.txt");
    snprintf(name, sizeof(name), "%s", gf_mode_name(tm->mode));
    gf_write_file_utf8(mp, name, strlen(name));
}

/* ---------------- SOCKS5 router ---------------- */

static int ends_with_ci(const char *s, const char *suf)
{
    size_t ls = strlen(s), lf = strlen(suf);
    if (ls < lf)
        return 0;
    return _stricmp(s + ls - lf, suf) == 0;
}

static int gf_frag_target(const char *domain)
{
    static const char *const suffixes[] = {
        "youtube.com", "youtu.be", "googlevideo.com", "ytimg.com",
        "ggpht.com", "youtube-nocookie.com", "googleusercontent.com",
        "googleapis.com", "gstatic.com", "google.com"
    };
    size_t i;
    if (!domain || !domain[0])
        return 0;
    for (i = 0; i < sizeof(suffixes) / sizeof(suffixes[0]); i++)
        if (ends_with_ci(domain, suffixes[i]))
            return 1;
    return 0;
}

static int send_full(SOCKET s, const char *buf, int len)
{
    int sent = 0;
    while (sent < len) {
        int n = send(s, buf + sent, len - sent, 0);
        if (n <= 0)
            return -1;
        sent += n;
    }
    return 0;
}

static int recv_exact(SOCKET s, char *buf, int len)
{
    int got = 0;
    while (got < len) {
        int n = recv(s, buf + got, len - got, 0);
        if (n <= 0)
            return -1;
        got += n;
    }
    return 0;
}

static void relay_pump_ex(SOCKET from, SOCKET to, int frag)
{
    char buf[16384];
    int first = 1;
    for (;;) {
        int n = recv(from, buf, sizeof(buf), 0);
        if (n <= 0)
            break;
        if (first && frag && n >= 6 &&
            (unsigned char)buf[0] == 0x16 && (unsigned char)buf[1] == 0x03) {
            int cut1 = 1;
            int cut2 = (n > 24) ? 24 : (n - 1);
            DWORD nd = 1;
            setsockopt(to, IPPROTO_TCP, TCP_NODELAY, (char *)&nd, sizeof(nd));
            first = 0;
            if (send_full(to, buf, cut1) != 0)
                break;
            Sleep(6);
            if (send_full(to, buf + cut1, cut2 - cut1) != 0)
                break;
            Sleep(6);
            if (send_full(to, buf + cut2, n - cut2) != 0)
                break;
            continue;
        }
        first = 0;
        if (send_full(to, buf, n) != 0)
            break;
    }
}

static void relay_pump(SOCKET from, SOCKET to)
{
    relay_pump_ex(from, to, 0);
}

static DWORD WINAPI relay_thread(LPVOID arg)
{
    gf_relay_t *r = (gf_relay_t *)arg;
    relay_pump_ex(r->a, r->b, r->frag);
    shutdown(r->a, SD_BOTH);
    shutdown(r->b, SD_BOTH);
    free(r);
    return 0;
}

static SOCKET tcp_connect_ex(struct sockaddr *sa, int salen, DWORD timeout_ms)
{
    SOCKET s = socket(sa->sa_family, SOCK_STREAM, IPPROTO_TCP);
    u_long nb = 1;
    if (s == INVALID_SOCKET)
        return INVALID_SOCKET;
    ioctlsocket(s, FIONBIO, &nb);
    if (connect(s, sa, salen) != 0) {
        fd_set w;
        struct timeval tv;
        int soerr = 0;
        int slen = (int)sizeof(soerr);
        if (WSAGetLastError() != WSAEWOULDBLOCK) {
            closesocket(s);
            return INVALID_SOCKET;
        }
        FD_ZERO(&w);
        FD_SET(s, &w);
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        if (select(0, NULL, &w, NULL, &tv) != 1) {
            closesocket(s);
            return INVALID_SOCKET;
        }
        if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&soerr, &slen) != 0 ||
            soerr != 0) {
            closesocket(s);
            return INVALID_SOCKET;
        }
    }
    nb = 0;
    ioctlsocket(s, FIONBIO, &nb);
    return s;
}

static int connect_host_port(const char *host, unsigned short port, SOCKET *out)
{
    char portstr[8];
    struct addrinfo hints, *res = NULL, *it;
    SOCKET s = INVALID_SOCKET;

    snprintf(portstr, sizeof(portstr), "%u", (unsigned)port);
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, portstr, &hints, &res) != 0)
        return -1;
    for (it = res; it; it = it->ai_next) {
        s = tcp_connect_ex(it->ai_addr, (int)it->ai_addrlen, 3500);
        if (s != INVALID_SOCKET)
            break;
    }
    freeaddrinfo(res);
    if (s == INVALID_SOCKET)
        return -1;
    *out = s;
    return 0;
}

static int socks5_client_handshake(SOCKET s, const char *domain,
                                   const unsigned char *addr, int atyp,
                                   unsigned short port)
{
    unsigned char greet[3] = {0x05, 0x01, 0x00};
    unsigned char resp[2];
    unsigned char req[320];
    unsigned char rep[4];
    int n = 0;
    int alen;
    DWORD tmo = 5000;

    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&tmo, sizeof(tmo));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (char *)&tmo, sizeof(tmo));

    if (send(s, (const char *)greet, 3, 0) != 3)
        return -1;
    if (recv_exact(s, (char *)resp, 2) != 0 || resp[0] != 0x05 || resp[1] != 0x00)
        return -1;

    req[n++] = 0x05;
    req[n++] = 0x01;
    req[n++] = 0x00;
    if (atyp == 3) {
        size_t dl = strlen(domain);
        if (dl == 0 || dl > 255)
            return -1;
        req[n++] = 0x03;
        req[n++] = (unsigned char)dl;
        memcpy(req + n, domain, dl);
        n += (int)dl;
    } else if (atyp == 1) {
        req[n++] = 0x01;
        memcpy(req + n, addr, 4);
        n += 4;
    } else if (atyp == 4) {
        req[n++] = 0x04;
        memcpy(req + n, addr, 16);
        n += 16;
    } else {
        return -1;
    }
    req[n++] = (unsigned char)(port >> 8);
    req[n++] = (unsigned char)(port & 0xFF);

    if (send(s, (const char *)req, n, 0) != n)
        return -1;
    if (recv_exact(s, (char *)rep, 4) != 0 || rep[0] != 0x05 || rep[1] != 0x00)
        return -1;
    if (rep[3] == 1) {
        alen = 4;
    } else if (rep[3] == 4) {
        alen = 16;
    } else if (rep[3] == 3) {
        unsigned char l;
        if (recv_exact(s, (char *)&l, 1) != 0)
            return -1;
        alen = (int)l;
    } else {
        return -1;
    }
    {
        char rest[262];
        if (recv_exact(s, rest, alen + 2) != 0)
            return -1;
    }

    tmo = 0;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&tmo, sizeof(tmo));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (char *)&tmo, sizeof(tmo));
    return 0;
}

static int connect_target(gf_tunnel_t *tm, const char *domain, const unsigned char *addr,
                          int atyp, unsigned short port, SOCKET *out)
{
    gf_mode_t mode = tm->mode;

    if (mode == GF_MODE_MOB1 || mode == GF_MODE_MOB2) {
        if (connect_host_port("127.0.0.1", GF_BACKEND_SOCKS, out) != 0)
            return -1;
        if (socks5_client_handshake(*out, domain, addr, atyp, port) != 0) {
            closesocket(*out);
            *out = INVALID_SOCKET;
            return -1;
        }
        return 0;
    }
    if (mode == GF_MODE_WIFI) {
        char host[256];
        snprintf(host, sizeof(host), "%s", tm->wifi_host);
        if (!host[0])
            snprintf(host, sizeof(host), "%s", GF_WIFI_DEFAULT_HOST);
        if (connect_host_port(host,
                              tm->wifi_port ? tm->wifi_port : (unsigned short)GF_WIFI_DEFAULT_PORT,
                              out) != 0)
            return -1;
        if (socks5_client_handshake(*out, domain, addr, atyp, port) != 0) {
            closesocket(*out);
            *out = INVALID_SOCKET;
            return -1;
        }
        return 0;
    }

    if (atyp == 1) {
        struct sockaddr_in sa;
        SOCKET s;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = htons(port);
        memcpy(&sa.sin_addr, addr, 4);
        s = tcp_connect_ex((struct sockaddr *)&sa, sizeof(sa), 3500);
        if (s == INVALID_SOCKET)
            return -1;
        *out = s;
        return 0;
    } else if (atyp == 4) {
        struct sockaddr_in6 sa;
        SOCKET s;
        memset(&sa, 0, sizeof(sa));
        sa.sin6_family = AF_INET6;
        sa.sin6_port = htons(port);
        memcpy(&sa.sin6_addr, addr, 16);
        s = tcp_connect_ex((struct sockaddr *)&sa, sizeof(sa), 3500);
        if (s == INVALID_SOCKET)
            return -1;
        *out = s;
        return 0;
    } else {
        char portstr[8];
        char host[256];
        struct addrinfo hints, *res = NULL, *it;
        SOCKET s = INVALID_SOCKET;

        snprintf(host, sizeof(host), "%s", domain);
        snprintf(portstr, sizeof(portstr), "%u", (unsigned)port);
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(host, portstr, &hints, &res) != 0)
            return -1;
        for (it = res; it; it = it->ai_next) {
            s = tcp_connect_ex(it->ai_addr, (int)it->ai_addrlen, 3500);
            if (s != INVALID_SOCKET)
                break;
        }
        freeaddrinfo(res);
        if (s == INVALID_SOCKET)
            return -1;
        *out = s;
        return 0;
    }
}

static void handle_socks_client(gf_tunnel_t *tm, SOCKET c)
{
    unsigned char hs[2], req[4];
    unsigned char addr[300];
    int alen = 0, atyp;
    unsigned short port = 0;
    char domain[256] = {0};
    SOCKET b = INVALID_SOCKET;
    unsigned char okreply[10] = {5, 0, 0, 1, 0, 0, 0, 0, 0, 0};
    unsigned char failreply[10] = {5, 1, 0, 1, 0, 0, 0, 0, 0, 0};
    unsigned char nocmdreply[10] = {5, 7, 0, 1, 0, 0, 0, 0, 0, 0};
    DWORD tmo = 10000;

    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (char *)&tmo, sizeof(tmo));
    setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, (char *)&tmo, sizeof(tmo));

    if (recv_exact(c, (char *)hs, 2) != 0 || hs[0] != 5) {
        closesocket(c);
        return;
    }
    if (send(c, "\x05\x00", 2, 0) != 2) {
        closesocket(c);
        return;
    }
    if (recv_exact(c, (char *)req, 4) != 0) {
        closesocket(c);
        return;
    }
    atyp = req[3];
    if (atyp == 1) {
        alen = 4;
    } else if (atyp == 3) {
        unsigned char l;
        if (recv_exact(c, (char *)&l, 1) != 0) {
            closesocket(c);
            return;
        }
        alen = (int)l;
    } else if (atyp == 4) {
        alen = 16;
    } else {
        send(c, (char *)failreply, 10, 0);
        closesocket(c);
        return;
    }
    if (alen > (int)sizeof(addr) - 2) {
        closesocket(c);
        return;
    }
    if (recv_exact(c, (char *)addr, alen + 2) != 0) {
        closesocket(c);
        return;
    }
    port = (unsigned short)(((unsigned)addr[alen] << 8) | (unsigned)addr[alen + 1]);
    if (atyp == 3) {
        memcpy(domain, addr, (size_t)alen);
        domain[alen] = 0;
    }

    if (req[1] != 1) {
        send(c, (char *)nocmdreply, 10, 0);
        closesocket(c);
        return;
    }

    tmo = 0;
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (char *)&tmo, sizeof(tmo));
    setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, (char *)&tmo, sizeof(tmo));

    gf_log("socks: CONNECT %s:%u (%s)",
           domain[0] ? domain : "<ip>", (unsigned)port, gf_mode_name(tm->mode));
    if (connect_target(tm, domain, addr, atyp, port, &b) != 0) {
        gf_log("socks: FAILED %s:%u err=%lu",
               domain[0] ? domain : "<ip>", (unsigned)port,
               (unsigned long)WSAGetLastError());
        send(c, (char *)failreply, 10, 0);
        closesocket(c);
        return;
    }
    if (tm->mode == GF_MODE_DPI && gf_frag_target(domain))
        gf_log("socks: DPI fragment %s", domain);
    if (send(c, (char *)okreply, 10, 0) != 10) {
        closesocket(c);
        closesocket(b);
        return;
    }

    {
        gf_relay_t *r = (gf_relay_t *)malloc(sizeof(*r));
        HANDLE th = NULL;
        if (!r) {
            closesocket(c);
            closesocket(b);
            return;
        }
        r->a = c;
        r->b = b;
        r->frag = (tm->mode == GF_MODE_DPI && gf_frag_target(domain)) ? 1 : 0;
        th = CreateThread(NULL, 0, relay_thread, r, 0, NULL);
        if (th)
            CloseHandle(th);
        relay_pump(b, c);
        shutdown(c, SD_BOTH);
        shutdown(b, SD_BOTH);
        if (th) {
            WaitForSingleObject(th, 3000);
            CloseHandle(th);
        }
        closesocket(c);
        closesocket(b);
    }
}

static DWORD WINAPI socks_session_thread(LPVOID arg)
{
    sock_session_t *ss = (sock_session_t *)arg;
    handle_socks_client(ss->tm, ss->c);
    free(ss);
    return 0;
}

static DWORD WINAPI router_thread(LPVOID arg)
{
    gf_tunnel_t *tm = (gf_tunnel_t *)arg;
    WSADATA wsa;
    static const unsigned short ports[3] = {GF_ROUTER_DEFAULT, 1081, 2080};
    size_t i;

    if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0)
        tm->router_wsa = 1;

    for (i = 0; i < sizeof(ports) / sizeof(ports[0]); i++) {
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in sa;
        BOOL reuse = TRUE;
        if (s == INVALID_SOCKET)
            break;
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (char *)&reuse, sizeof(reuse));
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = htons(ports[i]);
        if (inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr) != 1) {
            closesocket(s);
            continue;
        }
        if (bind(s, (struct sockaddr *)&sa, sizeof(sa)) == 0 && listen(s, 16) == 0) {
            tm->router_sock = s;
            InterlockedExchange(&tm->router_port, (LONG)ports[i]);
            gf_log("router: listening on 127.0.0.1:%u", (unsigned)ports[i]);
            break;
        }
        gf_log("router: bind FAILED on %u err=%lu (another kenny.exe running?)",
               (unsigned)ports[i], (unsigned long)WSAGetLastError());
        closesocket(s);
    }
    if (tm->router_sock == INVALID_SOCKET) {
        gf_log("router: NO PORT AVAILABLE, browser proxy will not work");
        return 1;
    }

    while (InterlockedCompareExchange(&tm->router_running, 0, 0) != 0) {
        SOCKET c = accept(tm->router_sock, NULL, NULL);
        if (c == INVALID_SOCKET)
            break;
        gf_log("socks: client accepted");
        {
            sock_session_t *ss = (sock_session_t *)malloc(sizeof(*ss));
            if (ss) {
                HANDLE th;
                ss->tm = tm;
                ss->c = c;
                th = CreateThread(NULL, 0, socks_session_thread, ss, 0, NULL);
                if (th)
                    CloseHandle(th);
                else {
                    closesocket(c);
                    free(ss);
                }
            } else {
                closesocket(c);
            }
        }
    }
    return 0;
}

static void gf_router_start(gf_tunnel_t *tm)
{
    tm->router_sock = INVALID_SOCKET;
    tm->router_port = 0;
    tm->router_wsa = 0;
    InterlockedExchange(&tm->router_running, 1);
    tm->router_thread = CreateThread(NULL, 0, router_thread, tm, 0, NULL);
}

void gf_router_stop(gf_tunnel_t *tm)
{
    if (tm->router_thread == NULL)
        return;
    InterlockedExchange(&tm->router_running, 0);
    if (tm->router_sock != INVALID_SOCKET) {
        closesocket(tm->router_sock);
        tm->router_sock = INVALID_SOCKET;
    }
    WaitForSingleObject(tm->router_thread, 3000);
    CloseHandle(tm->router_thread);
    tm->router_thread = NULL;
    if (tm->router_wsa) {
        WSACleanup();
        tm->router_wsa = 0;
    }
}

/* ---------------- ping probe ---------------- */

static int probe_ms(const char *host, unsigned short port, int use_socks)
{
    SOCKET s = INVALID_SOCKET;
    u_long nonblock = 1;
    struct addrinfo hints, *res = NULL, *it;
    char portstr[8];
    LARGE_INTEGER freq, t0, t1;
    fd_set wset;
    struct timeval tv;
    int ms = -1;
    int connected = 0;

    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);

    snprintf(portstr, sizeof(portstr), "%u", (unsigned)port);
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, portstr, &hints, &res) != 0)
        return -1;

    for (it = res; it && !connected; it = it->ai_next) {
        s = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
        if (s == INVALID_SOCKET)
            continue;
        ioctlsocket(s, FIONBIO, &nonblock);
        if (connect(s, it->ai_addr, (int)it->ai_addrlen) == 0) {
            connected = 1;
            break;
        }
        FD_ZERO(&wset);
        FD_SET(s, &wset);
        tv.tv_sec = 1;
        tv.tv_usec = 500000;
        if (select(s + 1, NULL, &wset, NULL, &tv) > 0) {
            int err = 0;
            int errlen = (int)sizeof(err);
            if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&err, &errlen) == 0 && err == 0)
                connected = 1;
        }
        if (!connected) {
            closesocket(s);
            s = INVALID_SOCKET;
        }
    }
    freeaddrinfo(res);
    if (!connected) {
        if (s != INVALID_SOCKET)
            closesocket(s);
        return -1;
    }

    {
        u_long block = 0;
        DWORD tmo = 1500;
        unsigned char hs[2], req[16], rep[16];
        int ok = 1;
        ioctlsocket(s, FIONBIO, &block);
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&tmo, sizeof(tmo));
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (char *)&tmo, sizeof(tmo));
        if (use_socks) {
            hs[0] = 0x05;
            hs[1] = 0x01;
            req[0] = 0x05;
            req[1] = 0x01;
            req[2] = 0x00;
            req[3] = 0x01;
            req[4] = 1; req[5] = 1; req[6] = 1; req[7] = 1;
            req[8] = 0x01; req[9] = 0xBB;
            if (send(s, (const char *)hs, 2, 0) != 2 ||
                recv(s, (char *)rep, 2, 0) != 2 || rep[0] != 0x05 || rep[1] != 0x00 ||
                send(s, (const char *)req, 10, 0) != 10 ||
                recv(s, (char *)rep, 4, 0) != 4 || rep[1] != 0x00)
                ok = 0;
            if (ok) {
                int left = (rep[3] == 1) ? 6 : (rep[3] == 4) ? 18 : 2;
                while (left > 0) {
                    int n = recv(s, (char *)rep, left, 0);
                    if (n <= 0) { ok = 0; break; }
                    left -= n;
                }
            }
        }
        QueryPerformanceCounter(&t1);
        if (ok)
            ms = (int)((t1.QuadPart - t0.QuadPart) * 1000 / freq.QuadPart);
    }
    closesocket(s);
    return ms;
}

int gf_tunnel_ping(gf_tunnel_t *tm)
{
    DWORD now = GetTickCount();
    gf_mode_t m = tm->mode;
    int ms;

    if (tm->last_ping_tick != 0 &&
        (LONG)(now - (DWORD)tm->last_ping_tick) < 3000)
        return (int)tm->last_ping_ms;

    if (m == GF_MODE_MOB1 || m == GF_MODE_MOB2)
        ms = probe_ms("127.0.0.1", (unsigned short)GF_BACKEND_SOCKS, 1);
    else if (m == GF_MODE_WIFI)
        ms = probe_ms(tm->wifi_host[0] ? tm->wifi_host : GF_WIFI_DEFAULT_HOST,
                      tm->wifi_port ? tm->wifi_port : (unsigned short)GF_WIFI_DEFAULT_PORT, 1);
    else
        ms = probe_ms(GF_PING_TARGET, GF_PING_TARGET_PORT, 0);

    InterlockedExchange(&tm->last_ping_ms, (LONG)ms);
    InterlockedExchange(&tm->last_ping_tick, (LONG)now);
    return ms;
}

/* ---------------- lifecycle ---------------- */

void gf_tunnel_init(gf_tunnel_t *tm, const wchar_t *base, HANDLE job)
{
    wchar_t path[GF_MAX_PATH];
    char *data = NULL;
    size_t len = 0;

    ZeroMemory(tm, sizeof(*tm));
    tm->job = job;
    tm->router_sock = INVALID_SOCKET;
    tm->mode = GF_MODE_MOB1;
    tm->last_ping_ms = -1;
    snprintf(tm->wifi_host, sizeof(tm->wifi_host), "%s", GF_WIFI_DEFAULT_HOST);
    tm->wifi_port = (unsigned short)GF_WIFI_DEFAULT_PORT;

    gf_path_join(tm->base_dir, GF_MAX_PATH, base, L"");
    gf_path_join(tm->dpi_dir, GF_MAX_PATH, base, L"dpi");
    CreateDirectoryW(tm->dpi_dir, NULL);

    gf_path_join(tm->engine_path, GF_MAX_PATH, tm->dpi_dir, L"xray.exe");
    if (gf_file_exists(tm->engine_path)) {
        tm->engine_kind = 1;
    } else {
        gf_path_join(tm->engine_path, GF_MAX_PATH, tm->dpi_dir, L"sing-box.exe");
        if (gf_file_exists(tm->engine_path)) {
            tm->engine_kind = 2;
        } else {
            tm->engine_path[0] = 0;
            tm->engine_kind = 0;
        }
    }

    gf_path_join(path, GF_MAX_PATH, tm->dpi_dir, L"key.txt");
    if (gf_read_file_utf8(path, &data, &len)) {
        gf_trim(data);
        if (gf_starts_with_ci(data, "vless://")) {
            snprintf(tm->vless_key, sizeof(tm->vless_key), "%s", data);
            tm->has_key = TRUE;
        }
        free(data);
    }

    gf_path_join(path, GF_MAX_PATH, tm->dpi_dir, L"mode.txt");
    data = NULL;
    if (gf_read_file_utf8(path, &data, &len)) {
        gf_mode_t m;
        gf_trim(data);
        if (gf_parse_mode_name(data, &m))
            tm->mode = m;
        free(data);
    }

    gf_router_start(tm);
}

void gf_tunnel_stop(gf_tunnel_t *tm)
{
    if (tm->proc) {
        TerminateProcess(tm->proc, (UINT)0);
        WaitForSingleObject(tm->proc, 2000);
        CloseHandle(tm->proc);
        tm->proc = NULL;
    }
}

int gf_tunnel_set_mode(gf_tunnel_t *tm, gf_mode_t mode, char *err, size_t err_cch)
{
    wchar_t cfg[GF_MAX_PATH];
    wchar_t cmdline[GF_MAX_PATH * 3];
    const wchar_t *cfgname;

    if (err && err_cch > 0)
        err[0] = 0;
    gf_tunnel_stop(tm);
    InterlockedExchange(&tm->last_ping_tick, 0);

    if (mode == GF_MODE_OFF) {
        tm->mode = GF_MODE_OFF;
        gf_tunnel_persist_mode(tm);
        return 0;
    }
    if (mode == GF_MODE_WIFI) {
        tm->mode = GF_MODE_WIFI;
        gf_tunnel_persist_mode(tm);
        return 0;
    }
    if (mode == GF_MODE_DPI) {
        tm->mode = GF_MODE_DPI;
        gf_tunnel_persist_mode(tm);
        return 0;
    }
    if (mode != GF_MODE_MOB1 && mode != GF_MODE_MOB2)
        return -1;

    if (tm->engine_kind == 0) {
        set_err(err, err_cch, "tunnel engine not found: put xray.exe or sing-box.exe into dpi\\");
        return -1;
    }
    if (tm->has_key && !gf_tunnel_write_configs(tm, err, err_cch))
        return -1;

    cfgname = (mode == GF_MODE_MOB1) ? L"mob1.json" : L"mob2.json";
    gf_path_join(cfg, GF_MAX_PATH, tm->dpi_dir, cfgname);
    if (!gf_file_exists(cfg)) {
        set_err(err, err_cch, "config not found: import a vless:// key on the matrix page first");
        return -1;
    }

    _snwprintf(cmdline, sizeof(cmdline) / sizeof(wchar_t) - 1, L"\"%s\" run -c \"%s\"",
               tm->engine_path, cfg);
    cmdline[sizeof(cmdline) / sizeof(wchar_t) - 1] = 0;

    if (!gf_create_job_child(cmdline, tm->dpi_dir, tm->job, CREATE_NO_WINDOW, &tm->proc, NULL)) {
        tm->proc = NULL;
        set_err(err, err_cch, "failed to start tunnel engine process");
        return -1;
    }
    Sleep(400);
    {
        DWORD code = 0;
        if (GetExitCodeProcess(tm->proc, &code) && code != STILL_ACTIVE) {
            CloseHandle(tm->proc);
            tm->proc = NULL;
            set_err(err, err_cch, "engine exited immediately (invalid config?)");
            return -1;
        }
    }

    tm->mode = mode;
    gf_tunnel_persist_mode(tm);
    return 0;
}
