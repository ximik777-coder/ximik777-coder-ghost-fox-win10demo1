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
#include "control_api.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define GF_SINGLE_INSTANCE_MUTEX L"Local\\GhostFox_Kenny_SingleInstance"
#define GF_PROFILE_NAME L"profile"

static gf_control_state_t g_state;

static void gf_fatal(const wchar_t *text)
{
    MessageBoxW(NULL, text, L"Ghost Fox", MB_OK | MB_ICONERROR);
}

static void gf_wipe_session_traces(const wchar_t *profile)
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

static BOOL gf_prepare_compatibility_ini(const wchar_t *base)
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

static BOOL gf_generate_user_js(const wchar_t *base, gf_mode_t mode, unsigned long socks_port)
{
    wchar_t path[GF_MAX_PATH];
    char buf[8192];
    int off;

    gf_path_join(path, GF_MAX_PATH, base, L"profile\\user.js");

    if (mode == GF_MODE_OFF)
        off = snprintf(buf, sizeof(buf), "user_pref(\"network.proxy.type\", 0);\r\n");
    else
        off = snprintf(buf, sizeof(buf),
                       "user_pref(\"network.proxy.type\", 1);\r\n"
                       "user_pref(\"network.proxy.socks\", \"127.0.0.1\");\r\n"
                       "user_pref(\"network.proxy.socks_port\", %lu);\r\n",
                       socks_port);
    if (off < 0 || off >= (int)sizeof(buf))
        return FALSE;

    off += snprintf(buf + off, sizeof(buf) - (size_t)off,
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
                    "user_pref(\"toolkit.legacyUserProfileCustomizations.stylesheets\", true);\r\n");
    if (off < 0 || off >= (int)sizeof(buf))
        return FALSE;
    return gf_write_file_utf8(path, buf, (size_t)off);
}

static BOOL gf_uri_escape_path(const char *in, char *out, size_t out_cch)
{
    static const char safe[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~/";
    size_t j = 0;
    size_t i;

    for (i = 0; in[i]; i++) {
        unsigned char c = (unsigned char)in[i];
        if (strchr(safe, c) != NULL) {
            if (j + 1 >= out_cch)
                return 0;
            out[j++] = (char)c;
        } else {
            if (j + 4 >= out_cch)
                return 0;
            snprintf(out + j, 4, "%%%02X", (unsigned)c);
            j += 3;
        }
    }
    out[j] = 0;
    return 1;
}

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE hPrev, PWSTR pCmdLine, int nShow)
{
    wchar_t base[GF_MAX_PATH], core[GF_MAX_PATH], profile[GF_MAX_PATH];
    wchar_t uri[GF_MAX_PATH * 2], cmdline[GF_MAX_PATH * 3];
    char core_u8[GF_MAX_PATH], core_esc[GF_MAX_PATH * 3];
    HANDLE job = NULL, mutex = NULL, browser_proc = NULL;
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION info;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION ext;
    gf_mode_t mode;
    unsigned long router_port;
    char err[256];
    int ret = 0;

    (void)hInst;
    (void)hPrev;
    (void)pCmdLine;
    (void)nShow;

    mutex = CreateMutexW(NULL, TRUE, GF_SINGLE_INSTANCE_MUTEX);
    if (mutex && GetLastError() == ERROR_ALREADY_EXISTS) {
        gf_fatal(L"Ghost Fox is already running.");
        CloseHandle(mutex);
        return 0;
    }

    gf_get_module_dir(base, GF_MAX_PATH);
    if (!base[0]) {
        gf_fatal(L"Cannot determine Ghost Fox directory.");
        return 1;
    }
    gf_path_join(core, GF_MAX_PATH, base, L"core");
    gf_path_join(profile, GF_MAX_PATH, base, GF_PROFILE_NAME);

    if (!gf_dir_exists(core)) {
        gf_fatal(L"core\\ folder with librewolf.exe not found next to kenny.exe.");
        return 1;
    }
    CreateDirectoryW(profile, NULL);

    job = CreateJobObjectW(NULL, L"GhostFox_Kenny_Job");
    if (!job) {
        gf_fatal(L"CreateJobObject failed.");
        return 1;
    }
    ZeroMemory(&ext, sizeof(ext));
    ext.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &ext, sizeof(ext))) {
        gf_fatal(L"SetInformationJobObject failed.");
        CloseHandle(job);
        return 1;
    }

    gf_wipe_session_traces(profile);

    if (!gf_control_api_start(&g_state, base, job)) {
        gf_fatal(L"Cannot start local control API (ports 18080..18099 are busy?).");
        CloseHandle(job);
        if (mutex)
            CloseHandle(mutex);
        return 1;
    }
    {
        int waits = 0;
        while ((g_state.api_port == 0 || g_state.tunnel.router_port == 0) && waits < 100) {
            Sleep(50);
            waits++;
        }
    }
    if (g_state.api_port == 0 || g_state.tunnel.router_port == 0) {
        gf_fatal(L"Cannot bind local control/SOCKS ports (18080..18099 / 1080).");
        gf_control_api_stop(&g_state);
        CloseHandle(job);
        if (mutex)
            CloseHandle(mutex);
        return 1;
    }

    gf_prepare_compatibility_ini(base);
    router_port = (unsigned long)g_state.tunnel.router_port;
    mode = g_state.tunnel.mode;
    gf_generate_user_js(base, mode, router_port);

    err[0] = 0;
    gf_tunnel_set_mode(&g_state.tunnel, mode, err, sizeof(err));

    {
        wchar_t browser_exe[GF_MAX_PATH];
        gf_path_join(browser_exe, GF_MAX_PATH, core, L"librewolf.exe");
        if (!gf_file_exists(browser_exe)) {
            gf_fatal(L"core\\librewolf.exe not found.");
            gf_control_api_stop(&g_state);
            CloseHandle(job);
            if (mutex)
                CloseHandle(mutex);
            return 1;
        }
    }

    {
        wchar_t *esc_w;
        int n = WideCharToMultiByte(CP_UTF8, 0, core, -1, core_u8, (int)sizeof(core_u8), NULL, NULL);
        if (n <= 0 || !gf_uri_escape_path(core_u8, core_esc, sizeof(core_esc))) {
            gf_fatal(L"Path encoding failed.");
            gf_control_api_stop(&g_state);
            CloseHandle(job);
            if (mutex)
                CloseHandle(mutex);
            return 1;
        }
        esc_w = gf_utf8_to_wide(core_esc);
        if (!esc_w) {
            gf_fatal(L"Path encoding failed.");
            gf_control_api_stop(&g_state);
            CloseHandle(job);
            if (mutex)
                CloseHandle(mutex);
            return 1;
        }
        _snwprintf(uri, sizeof(uri) / sizeof(wchar_t) - 1,
                   L"file:///%s/matrix.html?api_port=%lu", esc_w, router_port);
        uri[sizeof(uri) / sizeof(wchar_t) - 1] = 0;
        free(esc_w);
    }

    _snwprintf(cmdline, sizeof(cmdline) / sizeof(wchar_t) - 1,
               L"\"%s\\librewolf.exe\" -no-remote -profile \"%s\" -url \"%s\"", core, profile,
               uri);
    cmdline[sizeof(cmdline) / sizeof(wchar_t) - 1] = 0;

    if (!gf_create_job_child(cmdline, core, job, 0, &browser_proc, NULL)) {
        gf_fatal(L"Failed to launch core\\librewolf.exe.");
        gf_control_api_stop(&g_state);
        CloseHandle(job);
        if (mutex)
            CloseHandle(mutex);
        return 1;
    }

    for (;;) {
        Sleep(500);
        if (!QueryInformationJobObject(job, JobObjectBasicAccountingInformation, &info,
                                       sizeof(info), NULL))
            break;
        if (info.ActiveProcesses == 0)
            break;
    }

    gf_control_api_stop(&g_state);
    gf_wipe_session_traces(profile);
    if (browser_proc)
        CloseHandle(browser_proc);
    CloseHandle(job);
    if (mutex)
        CloseHandle(mutex);
    return ret;
}
