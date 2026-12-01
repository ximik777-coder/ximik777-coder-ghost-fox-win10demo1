#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "profile_gen.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void gf_profile_wipe_traces(const wchar_t *profile)
{
    static const wchar_t *const k_trace_dirs[] = {
        L"cache2",                 L"startupCache",
        L"shader-cache",           L"crashes",
        L"minidumps",              L"datareporting",
        L"sessionstore-backups",   L"saved-telemetry-pids",
        NULL
    };
    wchar_t path[GF_MAX_PATH];
    int i;

    gf_path_join(path, GF_MAX_PATH, profile, L"parent.lock");
    gf_secure_delete(path);
    for (i = 0; k_trace_dirs[i]; i++) {
        wchar_t dir[GF_MAX_PATH];
        gf_path_join(dir, GF_MAX_PATH, profile, k_trace_dirs[i]);
        gf_wipe_dir(dir);
    }
}

BOOL gf_profile_prepare_compatibility_ini(const wchar_t *base)
{
    wchar_t app_ini[GF_MAX_PATH], comp_ini[GF_MAX_PATH], core_dir[GF_MAX_PATH];
    wchar_t browser_dir[GF_MAX_PATH];
    char *data = NULL, *ver = NULL, *bid = NULL, *core_u8 = NULL, *browser_u8 = NULL;
    char *content = NULL;
    size_t len = 0, need;
    BOOL ok = FALSE;
    char version[128] = "0.0";
    char buildid[128] = "0";

    gf_path_join(app_ini, GF_MAX_PATH, base, L"core\\application.ini");
    gf_path_join(comp_ini, GF_MAX_PATH, base, L"profile\\compatibility.ini");
    gf_path_join(core_dir, GF_MAX_PATH, base, L"core");
    gf_path_join(browser_dir, GF_MAX_PATH, base, L"core\\browser");
    if (gf_file_exists(comp_ini))
        return TRUE;
    if (!gf_read_file_utf8(app_ini, &data, &len))
        goto done;

    ver = gf_ini_lookup(data, "App", "Version");
    bid = gf_ini_lookup(data, "App", "BuildID");
    if (ver)
        snprintf(version, sizeof(version), "%s", ver);
    if (bid)
        snprintf(buildid, sizeof(buildid), "%s", bid);

    core_u8 = gf_wide_to_utf8(core_dir);
    browser_u8 = gf_wide_to_utf8(browser_dir);
    if (!core_u8 || !browser_u8)
        goto done;
    {
        char back_core[GF_MAX_PATH * 2], back_browser[GF_MAX_PATH * 2];
        size_t i, j;
        for (i = 0, j = 0; core_u8[i] && j < sizeof(back_core) - 2; i++)
            back_core[j++] = (core_u8[i] == '/') ? '\\' : core_u8[i];
        back_core[j] = 0;
        for (i = 0, j = 0; browser_u8[i] && j < sizeof(back_browser) - 2; i++)
            back_browser[j++] = (browser_u8[i] == '/') ? '\\' : browser_u8[i];
        back_browser[j] = 0;

        need = snprintf(NULL, 0,
                        "[Compatibility]\r\nLastVersion=%s_%s\r\n"
                        "LastOSABI=WINNT_x86_64-msvc\r\n"
                        "LastPlatformDir=%s\r\nLastAppDir=%s\r\n",
                        version, buildid, back_core, back_browser);
        if (need <= 0 || need >= 0x40000)
            goto done;
        content = (char *)malloc(need + 1);
        if (!content)
            goto done;
        snprintf(content, need + 1,
                 "[Compatibility]\r\nLastVersion=%s_%s\r\n"
                 "LastOSABI=WINNT_x86_64-msvc\r\n"
                 "LastPlatformDir=%s\r\nLastAppDir=%s\r\n",
                 version, buildid, back_core, back_browser);
        ok = gf_write_file_utf8(comp_ini, content, need);
    }
done:
    free(data);
    free(ver);
    free(bid);
    free(core_u8);
    free(browser_u8);
    free(content);
    return ok;
}

BOOL gf_profile_generate_user_js(const wchar_t *base, gf_mode_t mode,
                                 unsigned long socks_port, const char *file_uri_utf8)
{
    wchar_t path[GF_MAX_PATH];
    char *buf = NULL;
    size_t cap = 16384;
    int off;
    BOOL ok;

    gf_path_join(path, GF_MAX_PATH, base, L"profile\\user.js");

    buf = (char *)malloc(cap);
    if (!buf)
        return FALSE;

    if (mode == GF_MODE_OFF)
        off = snprintf(buf, cap, "user_pref(\"network.proxy.type\", 0);\r\n");
    else
        off = snprintf(buf, cap,
                       "user_pref(\"network.proxy.type\", 1);\r\n"
                       "user_pref(\"network.proxy.socks\", \"127.0.0.1\");\r\n"
                       "user_pref(\"network.proxy.socks_port\", %lu);\r\n",
                       socks_port);
    if (off < 0 || off >= (int)cap) {
        free(buf);
        return FALSE;
    }

    off += snprintf(buf + off, cap - (size_t)off,
                    "user_pref(\"network.proxy.socks_version\", 5);\r\n"
                    "user_pref(\"network.proxy.socks_remote_dns\", true);\r\n"
                    "user_pref(\"network.proxy.no_proxies_on\", \"localhost, 127.0.0.1, ::1\");\r\n"
                    "user_pref(\"network.proxy.allow_hijacking_localhost\", false);\r\n"
                    "user_pref(\"security.tls.enable_kyber\", false);\r\n"
                    "user_pref(\"network.http.http3.enable\", false);\r\n"
                    "user_pref(\"dom.security.https_only_mode\", true);\r\n"
                    "user_pref(\"network.trr.mode\", 2);\r\n"
                    "user_pref(\"network.trr.uri\", \"https://cloudflare-dns.com/dns-query\");\r\n"
                    "user_pref(\"network.trr.bootstrapAddress\", \"1.1.1.1\");\r\n"
                    "user_pref(\"browser.contentblocking.category\", \"strict\");\r\n"
                    "user_pref(\"privacy.trackingprotection.enabled\", true);\r\n"
                    "user_pref(\"privacy.trackingprotection.socialtracking.enabled\", true);\r\n"
                    "user_pref(\"privacy.trackingprotection.fingerprinting.enabled\", true);\r\n"
                    "user_pref(\"privacy.spoof_english\", 2);\r\n"
                    "user_pref(\"browser.shell.checkDefaultBrowser\", false);\r\n"
                    "user_pref(\"toolkit.legacyUserProfileCustomizations.stylesheets\", true);\r\n"
                    "user_pref(\"browser.startup.page\", 1);\r\n");
    if (off < 0 || off >= (int)cap) {
        free(buf);
        return FALSE;
    }

    if (file_uri_utf8 && file_uri_utf8[0]) {
        off += snprintf(buf + off, cap - (size_t)off,
                        "user_pref(\"browser.startup.homepage\", \"%s\");\r\n",
                        file_uri_utf8);
        if (off < 0 || off >= (int)cap) {
            free(buf);
            return FALSE;
        }
    }

    ok = gf_write_file_utf8(path, buf, (size_t)off);
    free(buf);
    return ok;
}
