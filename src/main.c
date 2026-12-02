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
#include "profile_gen.h"
#include "control_api.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define GF_SINGLE_INSTANCE_MUTEX L"Local\\GhostFox_Kenny_SingleInstance"
#define GF_PROFILE_NAME L"profile"
#define GF_LOG_NAME L"kenny.log"

static gf_control_state_t g_state;

static void gf_fatal(const wchar_t *text)
{
    gf_log("fatal: %ls", text);
    MessageBoxW(NULL, text, L"Ghost Fox", MB_OK | MB_ICONERROR);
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

static BOOL gf_build_matrix_uri(const wchar_t *core, unsigned long api_port,
                                wchar_t *uri, size_t uri_cch)
{
    char core_u8[GF_MAX_PATH];
    char core_esc[GF_MAX_PATH * 3];
    wchar_t *esc_w;
    int n;
    BOOL ok = FALSE;

    n = WideCharToMultiByte(CP_UTF8, 0, core, -1, core_u8, (int)sizeof(core_u8), NULL, NULL);
    if (n <= 0)
        return FALSE;
    if (!gf_uri_escape_path(core_u8, core_esc, sizeof(core_esc)))
        return FALSE;
    esc_w = gf_utf8_to_wide(core_esc);
    if (!esc_w)
        return FALSE;
    if (_snwprintf(uri, uri_cch - 1, L"file:///%s/matrix.html?api_port=%lu", esc_w,
                   api_port) > 0)
        ok = TRUE;
    uri[uri_cch - 1] = 0;
    free(esc_w);
    return ok;
}

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE hPrev, PWSTR pCmdLine, int nShow)
{
    wchar_t base[GF_MAX_PATH], core[GF_MAX_PATH], profile[GF_MAX_PATH];
    wchar_t log_path[GF_MAX_PATH], browser_exe[GF_MAX_PATH];
    wchar_t uri[GF_MAX_PATH * 2], cmdline[GF_MAX_PATH * 3];
    HANDLE job = NULL, mutex = NULL, browser_proc = NULL;
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION info;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION ext;
    gf_mode_t mode;
    unsigned long router_port, api_port;
    char err[256];
    char uri_u8[GF_MAX_PATH * 3];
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

    gf_path_join(log_path, GF_MAX_PATH, base, GF_LOG_NAME);
    gf_log_init(log_path);
    gf_log("==== Ghost Fox kenny.exe started ====");

    {
        HANDLE mu = CreateMutexW(NULL, TRUE, L"Local\\GhostFoxKennySingle");
        if (mu && GetLastError() == ERROR_ALREADY_EXISTS)
            gf_log("warning: another kenny.exe is already running (ports 1080/18080 may be busy)");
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

    gf_log("zero trace: wiping session leftovers");
    gf_profile_wipe_traces(profile);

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

    api_port = (unsigned long)g_state.api_port;
    router_port = (unsigned long)g_state.tunnel.router_port;
    gf_log("control api on 127.0.0.1:%lu, socks router on 127.0.0.1:%lu", api_port,
           router_port);

    if (!gf_build_matrix_uri(core, api_port, uri, sizeof(uri) / sizeof(wchar_t))) {
        gf_fatal(L"Path encoding failed.");
        gf_control_api_stop(&g_state);
        CloseHandle(job);
        if (mutex)
            CloseHandle(mutex);
        return 1;
    }
    {
        int n = WideCharToMultiByte(CP_UTF8, 0, uri, -1, uri_u8, (int)sizeof(uri_u8), NULL,
                                    NULL);
        uri_u8[(n > 0) ? (size_t)n - 1 : 0] = 0;
    }

    gf_profile_prepare_compatibility_ini(base);
    mode = g_state.tunnel.mode;
    gf_profile_generate_user_js(base, mode, router_port, uri_u8);
    gf_log("profile prepared (mode %s, socks port %lu)", gf_mode_name(mode), router_port);

    err[0] = 0;
    if (gf_tunnel_set_mode(&g_state.tunnel, mode, err, sizeof(err)) != 0) {
        gf_log("tunnel start failed (%s), falling back to OFF", err);
        gf_tunnel_set_mode(&g_state.tunnel, GF_MODE_OFF, NULL, 0);
        gf_profile_generate_user_js(base, GF_MODE_OFF, router_port, uri_u8);
    } else {
        gf_log("tunnel mode %s active", gf_mode_name(mode));
    }

    gf_path_join(browser_exe, GF_MAX_PATH, core, L"librewolf.exe");
    if (!gf_file_exists(browser_exe)) {
        gf_fatal(L"core\\librewolf.exe not found.");
        gf_control_api_stop(&g_state);
        CloseHandle(job);
        if (mutex)
            CloseHandle(mutex);
        return 1;
    }

    _snwprintf(cmdline, sizeof(cmdline) / sizeof(wchar_t) - 1,
               L"\"%s\\librewolf.exe\" -no-remote -profile \"%s\" -url \"%s\"", core, profile,
               uri);
    cmdline[sizeof(cmdline) / sizeof(wchar_t) - 1] = 0;
    gf_log("launching browser: %ls", cmdline);

    if (!gf_create_job_child(cmdline, core, job, 0, &browser_proc, NULL)) {
        gf_fatal(L"Failed to launch core\\librewolf.exe.");
        gf_control_api_stop(&g_state);
        CloseHandle(job);
        if (mutex)
            CloseHandle(mutex);
        return 1;
    }
    gf_log("browser pid %lu attached to job object",
           (unsigned long)GetProcessId(browser_proc));

    for (;;) {
        Sleep(500);
        if (!QueryInformationJobObject(job, JobObjectBasicAccountingInformation, &info,
                                       sizeof(info), NULL))
            break;
        if (info.ActiveProcesses == 0)
            break;
    }
    gf_log("job object empty (ActiveProcesses == 0), shutting down");

    gf_control_api_stop(&g_state);
    gf_profile_wipe_traces(profile);
    gf_log("zero trace: exit wipe done");
    gf_log_shutdown();
    if (browser_proc)
        CloseHandle(browser_proc);
    CloseHandle(job);
    if (mutex)
        CloseHandle(mutex);
    return ret;
}
