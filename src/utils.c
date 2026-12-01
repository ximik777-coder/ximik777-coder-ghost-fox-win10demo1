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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>

/* ---------------- thread-safe logging ---------------- */

static CRITICAL_SECTION g_log_cs;
static HANDLE g_log_file = INVALID_HANDLE_VALUE;
static int g_log_ready = 0;

BOOL gf_log_init(const wchar_t *log_path)
{
    InitializeCriticalSection(&g_log_cs);
    EnterCriticalSection(&g_log_cs);
    g_log_file = CreateFileW(log_path, GENERIC_WRITE, FILE_SHARE_READ, NULL,
                             OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (g_log_file != INVALID_HANDLE_VALUE) {
        SetFilePointer(g_log_file, 0, NULL, FILE_END);
        g_log_ready = 1;
    }
    LeaveCriticalSection(&g_log_cs);
    return (g_log_file != INVALID_HANDLE_VALUE) ? TRUE : FALSE;
}

void gf_log(const char *fmt, ...)
{
    char line[2048];
    SYSTEMTIME st;
    va_list ap;
    int n;
    DWORD written;
    DWORD tick;

    va_start(ap, fmt);
    n = _vsnprintf(line, sizeof(line) - 1, fmt, ap);
    va_end(ap);
    if (n < 0)
        n = 0;
    line[n] = 0;

    EnterCriticalSection(&g_log_cs);
    if (g_log_ready) {
        GetLocalTime(&st);
        tick = GetTickCount();
        {
            char stamped[2200];
            int m = _snprintf(stamped, sizeof(stamped) - 2,
                              "[%02u:%02u:%02u.%03u][%u] %s\r\n",
                              st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
                              (unsigned)(tick / 1000), line);
            if (m < 0)
                m = 0;
            stamped[m] = 0;
            WriteFile(g_log_file, stamped, (DWORD)strlen(stamped), &written, NULL);
            (void)written;
        }
        FlushFileBuffers(g_log_file);
    }
    LeaveCriticalSection(&g_log_cs);
}

void gf_log_shutdown(void)
{
    EnterCriticalSection(&g_log_cs);
    if (g_log_file != INVALID_HANDLE_VALUE) {
        CloseHandle(g_log_file);
        g_log_file = INVALID_HANDLE_VALUE;
    }
    g_log_ready = 0;
    LeaveCriticalSection(&g_log_cs);
    DeleteCriticalSection(&g_log_cs);
}

BOOL gf_file_exists(const wchar_t *path)
{
    DWORD attr = GetFileAttributesW(path);
    return (attr != INVALID_FILE_ATTRIBUTES) && !(attr & FILE_ATTRIBUTE_DIRECTORY);
}

BOOL gf_dir_exists(const wchar_t *path)
{
    DWORD attr = GetFileAttributesW(path);
    return (attr != INVALID_FILE_ATTRIBUTES) && (attr & FILE_ATTRIBUTE_DIRECTORY);
}

BOOL gf_read_file_utf8(const wchar_t *path, char **out_data, size_t *out_len)
{
    HANDLE h;
    LARGE_INTEGER sz;
    char *buf;
    DWORD rd = 0;
    size_t off = 0;

    *out_data = NULL;
    *out_len = 0;

    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return FALSE;
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > 0x4000000) {
        CloseHandle(h);
        return FALSE;
    }
    buf = (char *)malloc((size_t)sz.QuadPart + 1);
    if (!buf) {
        CloseHandle(h);
        return FALSE;
    }
    if (!ReadFile(h, buf, (DWORD)sz.QuadPart, &rd, NULL) || rd != (DWORD)sz.QuadPart) {
        free(buf);
        CloseHandle(h);
        return FALSE;
    }
    CloseHandle(h);

    if (rd >= 3 && (unsigned char)buf[0] == 0xEF && (unsigned char)buf[1] == 0xBB &&
        (unsigned char)buf[2] == 0xBF)
        off = 3;
    memmove(buf, buf + off, rd - off);
    buf[rd - off] = 0;
    *out_data = buf;
    *out_len = rd - off;
    return TRUE;
}

BOOL gf_write_file_utf8(const wchar_t *path, const char *data, size_t len)
{
    HANDLE h;
    DWORD written = 0;

    h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return FALSE;
    if (len > 0 && (!WriteFile(h, data, (DWORD)len, &written, NULL) || written != (DWORD)len)) {
        CloseHandle(h);
        return FALSE;
    }
    CloseHandle(h);
    return TRUE;
}

void gf_get_module_dir(wchar_t *buf, size_t cch)
{
    DWORD n = GetModuleFileNameW(NULL, buf, (DWORD)cch);
    wchar_t *slash;
    if (n == 0 || n >= (DWORD)cch) {
        if (cch > 0)
            buf[0] = 0;
        return;
    }
    slash = wcsrchr(buf, L'\\');
    if (slash)
        *slash = 0;
    else if (cch > 0)
        buf[0] = 0;
}

void gf_path_join(wchar_t *dst, size_t cch, const wchar_t *a, const wchar_t *b)
{
    size_t la = wcslen(a);
    int need_sep = (la > 0 && a[la - 1] != L'\\' && a[la - 1] != L'/');
    int n;

    if (need_sep)
        n = _snwprintf(dst, cch - 1, L"%s\\%s", a, b);
    else
        n = _snwprintf(dst, cch - 1, L"%s%s", a, b);
    (void)n;
    dst[cch - 1] = 0;
}

char *gf_wide_to_utf8(const wchar_t *w)
{
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
    char *s;
    if (n <= 0)
        return NULL;
    s = (char *)malloc((size_t)n);
    if (!s)
        return NULL;
    if (WideCharToMultiByte(CP_UTF8, 0, w, -1, s, n, NULL, NULL) <= 0) {
        free(s);
        return NULL;
    }
    return s;
}

wchar_t *gf_utf8_to_wide(const char *s)
{
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, NULL, 0);
    wchar_t *w;
    if (n <= 0)
        return NULL;
    w = (wchar_t *)malloc((size_t)n * sizeof(wchar_t));
    if (!w)
        return NULL;
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, w, n) <= 0) {
        free(w);
        return NULL;
    }
    return w;
}

char *gf_strdup(const char *s)
{
    size_t n = strlen(s) + 1;
    char *p = (char *)malloc(n);
    if (p)
        memcpy(p, s, n);
    return p;
}

void gf_trim(char *s)
{
    size_t len;
    char *p = s;

    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
        p++;
    if (p != s)
        memmove(s, p, strlen(p) + 1);
    len = strlen(s);
    while (len > 0 &&
           (s[len - 1] == ' ' || s[len - 1] == '\t' || s[len - 1] == '\r' || s[len - 1] == '\n'))
        s[--len] = 0;
}

int gf_starts_with_ci(const char *s, const char *prefix)
{
    size_t n = strlen(prefix);
    if (_strnicmp(s, prefix, n) != 0)
        return 0;
    return 1;
}

int gf_equals_ci(const char *a, const char *b)
{
    return _stricmp(a, b) == 0;
}

char *gf_ini_lookup(const char *data, const char *section, const char *key)
{
    const char *p = data;
    int in_sec = (section == NULL);
    char line[1024];

    while (p && *p) {
        const char *eol = strchr(p, '\n');
        size_t linelen = eol ? (size_t)(eol - p) : strlen(p);
        char *eq, *k, *val;
        size_t vl;

        if (linelen >= sizeof(line))
            linelen = sizeof(line) - 1;
        memcpy(line, p, linelen);
        line[linelen] = 0;
        gf_trim(line);

        if (line[0] == '[') {
            char *close_br = strchr(line, ']');
            if (close_br && section) {
                *close_br = 0;
                in_sec = (_stricmp(line + 1, section) == 0);
            }
        } else if (line[0] != '#' && line[0] != ';' && line[0] != 0 && in_sec) {
            eq = strchr(line, '=');
            if (eq) {
                *eq = 0;
                k = line;
                gf_trim(k);
                if (_stricmp(k, key) == 0) {
                    val = eq + 1;
                    gf_trim(val);
                    vl = strlen(val);
                    if (vl >= 2 && ((val[0] == '"' && val[vl - 1] == '"') ||
                                    (val[0] == '\'' && val[vl - 1] == '\''))) {
                        val[vl - 1] = 0;
                        val++;
                    }
                    return gf_strdup(val);
                }
            }
        }
        p = eol ? eol + 1 : NULL;
    }
    return NULL;
}

BOOL gf_create_job_child(const wchar_t *cmdline, const wchar_t *workdir, HANDLE job,
                         DWORD extra_flags, HANDLE *out_proc, DWORD *out_pid)
{
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    BOOL ok;

    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    ZeroMemory(&pi, sizeof(pi));

    ok = CreateProcessW(NULL, (wchar_t *)cmdline, NULL, NULL, FALSE,
                        extra_flags | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
                        NULL, workdir, &si, &pi);
    if (!ok)
        return FALSE;

    if (job != NULL && AssignProcessToJobObject(job, pi.hProcess) == 0) {
        TerminateProcess(pi.hProcess, (UINT)1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return FALSE;
    }

    if (ResumeThread(pi.hThread) == (DWORD)-1) {
        TerminateProcess(pi.hProcess, (UINT)1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return FALSE;
    }

    CloseHandle(pi.hThread);
    if (out_pid)
        *out_pid = pi.dwProcessId;
    if (out_proc)
        *out_proc = pi.hProcess;
    else
        CloseHandle(pi.hProcess);
    return TRUE;
}

void gf_secure_delete(const wchar_t *path)
{
    HANDLE h;
    LARGE_INTEGER sz;
    LARGE_INTEGER remaining;
    unsigned char zero[4096];
    DWORD written;

    if (!gf_file_exists(path))
        return;
    h = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        DeleteFileW(path);
        return;
    }
    memset(zero, 0, sizeof(zero));
    if (GetFileSizeEx(h, &sz) && sz.QuadPart > 0) {
        remaining.QuadPart = sz.QuadPart;
        SetFilePointer(h, 0, NULL, FILE_BEGIN);
        for (;;) {
            DWORD chunk = (remaining.QuadPart > (LONGLONG)sizeof(zero)) ? (DWORD)sizeof(zero)
                                                                        : (DWORD)remaining.QuadPart;
            if (chunk == 0)
                break;
            if (!WriteFile(h, zero, chunk, &written, NULL) || written != chunk)
                break;
            remaining.QuadPart -= (LONGLONG)chunk;
            if (remaining.QuadPart <= 0)
                break;
        }
        FlushFileBuffers(h);
    }
    CloseHandle(h);
    DeleteFileW(path);
}

void gf_wipe_dir(const wchar_t *dir)
{
    wchar_t pattern[GF_MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE f;

    if (!gf_dir_exists(dir))
        return;
    gf_path_join(pattern, GF_MAX_PATH, dir, L"*");
    f = FindFirstFileW(pattern, &fd);
    if (f == INVALID_HANDLE_VALUE)
        return;
    do {
        wchar_t full[GF_MAX_PATH];
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
            continue;
        gf_path_join(full, GF_MAX_PATH, dir, fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            gf_wipe_dir(full);
            RemoveDirectoryW(full);
        } else {
            gf_secure_delete(full);
        }
    } while (FindNextFileW(f, &fd));
    FindClose(f);
}
