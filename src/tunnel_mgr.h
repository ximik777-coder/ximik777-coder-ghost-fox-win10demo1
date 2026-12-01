#ifndef GHOST_FOX_TUNNEL_MGR_H
#define GHOST_FOX_TUNNEL_MGR_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#ifndef WINVER
#define WINVER 0x0601
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "utils.h"

typedef enum gf_mode {
    GF_MODE_OFF = 0,
    GF_MODE_MOB1 = 1,
    GF_MODE_MOB2 = 2,
    GF_MODE_WIFI = 3
} gf_mode_t;

#define GF_BACKEND_MOB1     2080
#define GF_BACKEND_MOB2     2081
#define GF_SOCKS_WIFI       10808
#define GF_ROUTER_DEFAULT   1080

typedef struct gf_tunnel {
    HANDLE job;
    wchar_t base_dir[GF_MAX_PATH];
    wchar_t dpi_dir[GF_MAX_PATH];
    wchar_t engine_path[GF_MAX_PATH];
    int engine_kind;
    HANDLE proc;
    volatile gf_mode_t mode;
    char vless_key[GF_VLESS_MAX];
    BOOL has_key;
    SOCKET router_sock;
    volatile LONG router_port;
    volatile LONG router_running;
    int router_wsa;
    HANDLE router_thread;
} gf_tunnel_t;

void gf_tunnel_init(gf_tunnel_t *tm, const wchar_t *base, HANDLE job);
void gf_tunnel_stop(gf_tunnel_t *tm);
void gf_router_stop(gf_tunnel_t *tm);
BOOL gf_tunnel_set_key(gf_tunnel_t *tm, const char *vless_uri);
void gf_tunnel_clear_key(gf_tunnel_t *tm);
BOOL gf_tunnel_write_configs(gf_tunnel_t *tm, char *err, size_t err_cch);
int gf_tunnel_set_mode(gf_tunnel_t *tm, gf_mode_t mode, char *err, size_t err_cch);
DWORD gf_tunnel_backend_port(gf_mode_t mode);
const char *gf_mode_name(gf_mode_t mode);
BOOL gf_parse_mode_name(const char *name, gf_mode_t *out);

#endif
