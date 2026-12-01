#ifndef GHOST_FOX_CONTROL_API_H
#define GHOST_FOX_CONTROL_API_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "utils.h"
#include "tunnel_mgr.h"

#define GF_API_PORT_MIN 18080
#define GF_API_PORT_MAX 18099

typedef struct gf_control_state {
    volatile LONG running;
    volatile LONG api_port;
    HANDLE thread;
    SOCKET sock;
    gf_tunnel_t tunnel;
    CRITICAL_SECTION lock;
} gf_control_state_t;

BOOL gf_control_api_start(gf_control_state_t *st, const wchar_t *base, HANDLE job);
void gf_control_api_stop(gf_control_state_t *st);

#endif
