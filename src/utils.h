#ifndef GHOST_FOX_UTILS_H
#define GHOST_FOX_UTILS_H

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

#define GF_MAX_PATH 1024
#define GF_VLESS_MAX 8192

BOOL gf_file_exists(const wchar_t *path);
BOOL gf_dir_exists(const wchar_t *path);
BOOL gf_read_file_utf8(const wchar_t *path, char **out_data, size_t *out_len);
BOOL gf_write_file_utf8(const wchar_t *path, const char *data, size_t len);

void gf_get_module_dir(wchar_t *buf, size_t cch);
void gf_path_join(wchar_t *dst, size_t cch, const wchar_t *a, const wchar_t *b);

char *gf_wide_to_utf8(const wchar_t *w);
wchar_t *gf_utf8_to_wide(const char *s);
char *gf_strdup(const char *s);
void gf_trim(char *s);
int gf_starts_with_ci(const char *s, const char *prefix);
int gf_equals_ci(const char *a, const char *b);
char *gf_ini_lookup(const char *data, const char *section, const char *key);

BOOL gf_create_job_child(const wchar_t *cmdline, const wchar_t *workdir, HANDLE job,
                         DWORD extra_flags, HANDLE *out_proc, DWORD *out_pid);

void gf_secure_delete(const wchar_t *path);
void gf_wipe_dir(const wchar_t *dir);

/* thread-safe logging */
BOOL gf_log_init(const wchar_t *log_path);
void gf_log(const char *fmt, ...);
void gf_log_shutdown(void);

#endif
