#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "control_api.h"
#include "tunnel_mgr.h"
#include "utils.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#define GF_HTTP_BUF 32768

static const char *const k_cors_headers =
    "Access-Control-Allow-Origin: *\r\n"
    "Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS\r\n"
    "Access-Control-Allow-Headers: Content-Type\r\n"
    "Cache-Control: no-store\r\n"
    "Connection: close\r\n";

static void json_escape(const char *in, char *out, size_t out_cch)
{
    size_t j = 0;
    for (; *in && j + 8 < out_cch; in++) {
        unsigned char c = (unsigned char)*in;
        if (c == '"' || c == '\\') {
            out[j++] = '\\';
            out[j++] = (char)c;
        } else if (c < 0x20) {
            j += (size_t)snprintf(out + j, out_cch - j, "\\u%04x", (unsigned)c);
        } else {
            out[j++] = (char)c;
        }
    }
    out[j] = 0;
}

static void send_response(SOCKET s, int code, const char *ctype, const char *body, size_t blen)
{
    char hdr[512];
    const char *reason;
    int n;

    switch (code) {
    case 200: reason = "OK"; break;
    case 204: reason = "No Content"; break;
    case 400: reason = "Bad Request"; break;
    case 404: reason = "Not Found"; break;
    case 405: reason = "Method Not Allowed"; break;
    case 500: reason = "Internal Server Error"; break;
    default: reason = "Error"; break;
    }

    n = snprintf(hdr, sizeof(hdr),
                 "HTTP/1.1 %d %s\r\n%sContent-Type: %s\r\nContent-Length: %u\r\n\r\n",
                 code, reason, k_cors_headers, ctype, (unsigned)blen);
    if (n > 0 && (size_t)n < sizeof(hdr))
        send(s, hdr, n, 0);
    if (blen > 0) {
        size_t sent = 0;
        while (sent < blen) {
            int n2 = send(s, body + sent, (int)(blen - sent), 0);
            if (n2 <= 0)
                break;
            sent += (size_t)n2;
        }
    }
}

static long parse_content_length(const char *buf, size_t head)
{
    char line[256];
    const char *p = buf;

    while (p && (size_t)(p - buf) < head) {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        char *colon;

        if (len >= sizeof(line))
            len = sizeof(line) - 1;
        memcpy(line, p, len);
        line[len] = 0;
        colon = strchr(line, ':');
        if (colon) {
            *colon = 0;
            if (_stricmp(line, "Content-Length") == 0)
                return strtol(colon + 1, NULL, 10);
        }
        if (!eol)
            break;
        p = eol + 1;
    }
    return 0;
}

static void url_decode(char *s)
{
    char *o = s;
    while (*s) {
        if (s[0] == '%' && isxdigit((unsigned char)s[1]) && isxdigit((unsigned char)s[2])) {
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

static int query_param(const char *query, const char *key, char *out, size_t out_cch)
{
    size_t klen = strlen(key);
    const char *p = query;

    while (p && *p) {
        const char *amp = strchr(p, '&');
        size_t seg = amp ? (size_t)(amp - p) : strlen(p);
        if (seg > klen && _strnicmp(p, key, klen) == 0 && p[klen] == '=') {
            size_t vlen = seg - klen - 1;
            if (vlen >= out_cch)
                vlen = out_cch - 1;
            memcpy(out, p + klen + 1, vlen);
            out[vlen] = 0;
            url_decode(out);
            return 1;
        }
        p = amp ? amp + 1 : NULL;
    }
    return 0;
}

static int extract_vless(const char *body, size_t len, char *out, size_t out_cch)
{
    const char *p = body;
    const char *end = body + len;

    while ((size_t)(end - p) >= 8) {
        if (_strnicmp(p, "vless://", 8) == 0) {
            const char *q = p;
            while (q < end && *q && *q != '\n' && *q != '\r' && *q != '"' && *q != ' ' &&
                   (size_t)(q - p) < out_cch - 1)
                q++;
            memcpy(out, p, (size_t)(q - p));
            out[q - p] = 0;
            return 1;
        }
        p++;
    }
    return 0;
}

static void build_status_json(gf_control_state_t *st, char *out, size_t out_cch)
{
    gf_mode_t m = st->tunnel.mode;
    BOOL up = (m == GF_MODE_WIFI || m == GF_MODE_DPI) || (st->tunnel.proc != NULL);
    DWORD backend = gf_tunnel_backend_port(m);
    int ping = gf_tunnel_ping(&st->tunnel);
    const char *engine = gf_engine_name(&st->tunnel);
    char wifi_esc[600];

    json_escape(st->tunnel.wifi_host, wifi_esc, sizeof(wifi_esc));

    snprintf(out, out_cch,
             "{\"ok\":true,\"mode\":\"%s\",\"socks_port\":%lu,\"backend_port\":%lu,"
             "\"tunnel\":%s,\"has_key\":%s,\"api_port\":%lu,"
             "\"ping_ms\":%d,\"engine\":\"%s\",\"wifi_host\":\"%s\",\"wifi_port\":%u}",
             gf_mode_name(m), (unsigned long)st->tunnel.router_port, (unsigned long)backend,
             up ? "true" : "false", st->tunnel.has_key ? "true" : "false",
             (unsigned long)st->api_port, ping, engine, wifi_esc,
             (unsigned)st->tunnel.wifi_port);
}

static void handle_config_post(gf_control_state_t *st, SOCKET c, const char *body,
                               size_t body_len)
{
    char uri[GF_VLESS_MAX];
    char err[256] = {0};
    char json[1024];
    char esc[300];

    if (!extract_vless(body, body_len, uri, sizeof(uri))) {
        if (strstr(body, "clear") != NULL) {
            gf_tunnel_clear_key(&st->tunnel);
            snprintf(json, sizeof(json), "{\"ok\":true,\"cleared\":true}");
            send_response(c, 200, "application/json", json, strlen(json));
            return;
        }
        send_response(c, 400, "application/json",
                      "{\"ok\":false,\"error\":\"no vless:// uri found in request body\"}", 52);
        return;
    }
    if (!gf_tunnel_set_key(&st->tunnel, uri)) {
        send_response(c, 400, "application/json", "{\"ok\":false,\"error\":\"invalid vless:// uri\"}",
                      43);
        return;
    }
    if (!gf_tunnel_write_configs(&st->tunnel, err, sizeof(err))) {
        json_escape(err, esc, sizeof(esc));
        snprintf(json, sizeof(json), "{\"ok\":false,\"error\":\"%s\"}", esc);
        send_response(c, 500, "application/json", json, strlen(json));
        return;
    }
    gf_log("control_api: vless key imported, configs written (%s)",
           gf_engine_name(&st->tunnel));
    snprintf(json, sizeof(json), "{\"ok\":true,\"mode\":\"%s\"}", gf_mode_name(st->tunnel.mode));
    send_response(c, 200, "application/json", json, strlen(json));
}

static void handle_client(gf_control_state_t *st, SOCKET c)
{
    char *buf = (char *)malloc(GF_HTTP_BUF);
    size_t used = 0, head = 0;
    DWORD tmo = 10000;
    char method[8] = {0}, target[2048] = {0}, path[1024] = {0}, query[1024] = {0};
    const char *body = NULL;
    size_t body_len = 0;
    char *sp1, *sp2, *q;

    if (!buf)
        return;
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (char *)&tmo, sizeof(tmo));
    setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, (char *)&tmo, sizeof(tmo));

    while (used + 1 < GF_HTTP_BUF) {
        int r = recv(c, buf + used, (int)(GF_HTTP_BUF - 1 - used), 0);
        if (r <= 0)
            break;
        used += (size_t)r;
        buf[used] = 0;
        {
            char *hend = strstr(buf, "\r\n\r\n");
            if (hend) {
                long clen;
                head = (size_t)(hend - buf) + 4;
                clen = parse_content_length(buf, head);
                if (clen < 0)
                    clen = 0;
                if (used < head + (size_t)clen)
                    continue;
                body = buf + head;
                body_len = (size_t)clen;
                break;
            }
        }
    }
    if (head == 0 || body_len >= GF_VLESS_MAX) {
        free(buf);
        return;
    }

    sp1 = strchr(buf, ' ');
    if (!sp1 || (size_t)(sp1 - buf) >= sizeof(method)) {
        free(buf);
        return;
    }
    memcpy(method, buf, (size_t)(sp1 - buf));
    method[sp1 - buf] = 0;
    sp2 = strchr(sp1 + 1, ' ');
    if (!sp2 || (size_t)(sp2 - (sp1 + 1)) >= sizeof(target)) {
        free(buf);
        return;
    }
    memcpy(target, sp1 + 1, (size_t)(sp2 - (sp1 + 1)));
    target[sp2 - (sp1 + 1)] = 0;

    q = strchr(target, '?');
    if (q) {
        *q = 0;
        snprintf(query, sizeof(query), "%s", q + 1);
    }
    snprintf(path, sizeof(path), "%s", target);

    if (strcmp(method, "OPTIONS") == 0) {
        send_response(c, 204, "text/plain", "", 0);
    } else if (strcmp(path, "/status") == 0) {
        char json[1024];
        build_status_json(st, json, sizeof(json));
        send_response(c, 200, "application/json", json, strlen(json));
    } else if (strcmp(path, "/mode") == 0) {
        char setv[32] = {0};
        if (query_param(query, "set", setv, sizeof(setv))) {
            gf_mode_t m;
            if (gf_parse_mode_name(setv, &m)) {
                char err[256] = {0};
                char whost[256] = {0};
                char wport[16] = {0};
                if (query_param(query, "host", whost, sizeof(whost))) {
                    unsigned short wpt = 0;
                    if (query_param(query, "port", wport, sizeof(wport)))
                        wpt = (unsigned short)strtoul(wport, NULL, 10);
                    gf_tunnel_set_wifi_endpoint(&st->tunnel, whost, wpt);
                }
                if (gf_tunnel_set_mode(&st->tunnel, m, err, sizeof(err)) == 0) {
                    char json[1024];
                    gf_log("control_api: mode set to %s", gf_mode_name(m));
                    build_status_json(st, json, sizeof(json));
                    send_response(c, 200, "application/json", json, strlen(json));
                } else {
                    char esc[300], json[512];
                    json_escape(err, esc, sizeof(esc));
                    snprintf(json, sizeof(json), "{\"ok\":false,\"error\":\"%s\"}", esc);
                    send_response(c, 500, "application/json", json, strlen(json));
                }
            } else {
                const char *e =
                    "{\"ok\":false,\"error\":\"unknown mode, use MOB1|MOB2|WIFI|DPI|OFF\"}";
                send_response(c, 400, "application/json", e, strlen(e));
            }
        } else {
            const char *e = "{\"ok\":false,\"error\":\"missing set parameter\"}";
            send_response(c, 400, "application/json", e, strlen(e));
        }
    } else if (strcmp(path, "/config") == 0) {
        if (strcmp(method, "POST") == 0 || strcmp(method, "PUT") == 0) {
            if (body)
                handle_config_post(st, c, body, body_len);
            else
                send_response(c, 400, "application/json",
                              "{\"ok\":false,\"error\":\"empty body\"}", 39);
        } else if (strcmp(method, "DELETE") == 0) {
            gf_tunnel_clear_key(&st->tunnel);
            send_response(c, 200, "application/json", "{\"ok\":true,\"cleared\":true}", 24);
        } else if (strcmp(method, "GET") == 0) {
            char json[128];
            snprintf(json, sizeof(json), "{\"ok\":true,\"has_key\":%s}",
                     st->tunnel.has_key ? "true" : "false");
            send_response(c, 200, "application/json", json, strlen(json));
        } else {
            send_response(c, 405, "application/json", "{\"ok\":false,\"error\":\"method\"}", 31);
        }
    } else if (strcmp(path, "/import") == 0) {
        if (strcmp(method, "POST") == 0 || strcmp(method, "PUT") == 0) {
            if (body)
                handle_config_post(st, c, body, body_len);
            else
                send_response(c, 400, "application/json",
                              "{\"ok\":false,\"error\":\"empty body\"}", 39);
        } else {
            send_response(c, 405, "application/json", "{\"ok\":false,\"error\":\"method\"}", 31);
        }
    } else {
        const char *e = "{\"ok\":false,\"error\":\"not found\"}";
        send_response(c, 404, "application/json", e, strlen(e));
    }
    free(buf);
}

static DWORD WINAPI server_thread(LPVOID arg)
{
    gf_control_state_t *st = (gf_control_state_t *)arg;
    WSADATA wsa;
    SOCKET srv = INVALID_SOCKET;
    DWORD port;
    DWORD chosen = 0;

    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
        return 1;

    for (port = GF_API_PORT_MIN; port <= GF_API_PORT_MAX; port++) {
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in sa;
        BOOL reuse = TRUE;
        if (s == INVALID_SOCKET)
            break;
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (char *)&reuse, sizeof(reuse));
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = htons((u_short)port);
        if (inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr) != 1) {
            closesocket(s);
            continue;
        }
        if (bind(s, (struct sockaddr *)&sa, sizeof(sa)) == 0 && listen(s, 8) == 0) {
            srv = s;
            chosen = port;
            break;
        }
        closesocket(s);
    }

    if (srv == INVALID_SOCKET) {
        WSACleanup();
        return 1;
    }

    st->sock = srv;
    InterlockedExchange(&st->api_port, (LONG)chosen);

    while (InterlockedCompareExchange(&st->running, 0, 0) != 0) {
        SOCKET c = accept(srv, NULL, NULL);
        if (c == INVALID_SOCKET)
            break;
        handle_client(st, c);
        closesocket(c);
    }

    closesocket(srv);
    WSACleanup();
    return 0;
}

BOOL gf_control_api_start(gf_control_state_t *st, const wchar_t *base, HANDLE job)
{
    ZeroMemory(st, sizeof(*st));
    st->sock = INVALID_SOCKET;
    st->running = 1;
    InitializeCriticalSection(&st->lock);

    gf_tunnel_init(&st->tunnel, base, job);

    st->thread = CreateThread(NULL, 0, server_thread, st, 0, NULL);
    if (st->thread == NULL) {
        gf_router_stop(&st->tunnel);
        DeleteCriticalSection(&st->lock);
        st->running = 0;
        return FALSE;
    }
    return TRUE;
}

void gf_control_api_stop(gf_control_state_t *st)
{
    gf_router_stop(&st->tunnel);
    gf_tunnel_stop(&st->tunnel);
    InterlockedExchange(&st->running, 0);
    if (st->sock != INVALID_SOCKET) {
        closesocket(st->sock);
        st->sock = INVALID_SOCKET;
    }
    if (st->thread) {
        WaitForSingleObject(st->thread, 3000);
        CloseHandle(st->thread);
        st->thread = NULL;
    }
    DeleteCriticalSection(&st->lock);
}
