#ifndef GHOST_FOX_PROFILE_GEN_H
#define GHOST_FOX_PROFILE_GEN_H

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
#include "tunnel_mgr.h"

void gf_profile_wipe_traces(const wchar_t *profile);
BOOL gf_profile_prepare_compatibility_ini(const wchar_t *base);
BOOL gf_profile_generate_user_js(const wchar_t *base, gf_mode_t mode,
                                 unsigned long socks_port, const char *file_uri_utf8);

#endif
