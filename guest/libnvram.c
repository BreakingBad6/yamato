#define _GNU_SOURCE
#include <dirent.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>
#define BUFSZ 4096
#define NBUF 32
#define MAX_LOGGED 1024
#define ARENA_SZ (768 * 1024)
#define NSLOT 16384
static char arena[ARENA_SZ];
static size_t arena_used;
static char pool[NBUF][BUFSZ];
static unsigned pool_idx;
static size_t xstrlen(const char *s);
struct value_slot {
    char *key;
    char *val;
    size_t cap;
};
static struct value_slot slots[NSLOT];
static char *arena_alloc(size_t n)
{
    char *p;
    n = (n + 15) & ~(size_t)15;
    if (n > ARENA_SZ - arena_used) return NULL;
    p = arena + arena_used;
    arena_used += n;
    return p;
}
static struct value_slot *value_slot(const char *key, int create)
{
    unsigned h = 2166136261u;
    const char *s;
    size_t i, tries;
    for (s = key; *s; s++) {
        h ^= (unsigned char)*s;
        h *= 16777619u;
    }
    for (i = h & (NSLOT - 1), tries = 0; tries < NSLOT; i = (i + 1) & (NSLOT - 1), tries++) {
        if (!slots[i].key) {
            size_t kl;
            if (!create) return NULL;
            kl = xstrlen(key) + 1;
            slots[i].key = arena_alloc(kl);
            if (!slots[i].key) return NULL;
            __builtin_memcpy(slots[i].key, key, kl);
            return &slots[i];
        }
        if (strcmp(slots[i].key, key) == 0) return &slots[i];
    }
    return NULL;
}
static char *logged[MAX_LOGGED];
static int nlogged;
static char logged_store[MAX_LOGGED][128];
static char store_dir[256];
static size_t xstrlen(const char *s)
{
    const char *p = s;
    while (*p) p++;
    return (size_t)(p - s);
}
static int xjoin(char *dst, size_t size, const char *a, const char *b)
{
    size_t la = xstrlen(a), lb = xstrlen(b);
    if (la + lb + 1 > size) {
        dst[0] = 0;
        return -1;
    }
    __builtin_memcpy(dst, a, la);
    __builtin_memcpy(dst + la, b, lb + 1);
    return 0;
}
static void log_line(const char *tag, const char *key, const char *value)
{
    char comm[32] = "", line[1024];
    const char *log = getenv("YA_NVRAM_LOG");
    ssize_t n = 0;
    int fd;
    if (!log || !*log) return;
    fd = open("/proc/self/comm", O_RDONLY);
    if (fd >= 0) {
        n = read(fd, comm, sizeof(comm) - 1);
        close(fd);
    }
    comm[n > 0 ? n : 0] = 0;
    if (n > 1 && comm[n - 1] == '\n') comm[n - 1] = 0;
    snprintf(line, sizeof(line), "%s %d %s %s%s%s\n", tag, (int)getpid(), comm, key, value ? "=" : "", value ? value : "");
    fd = open(log, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0) return;
    write(fd, line, strlen(line));
    close(fd);
}
static void log_key(const char *tag, const char *key)
{
    int i;
    if (!key) key = "(null)";
    for (i = 0; i < nlogged; i++)
        if (strcmp(logged[i], key) == 0) return;
    if (nlogged < MAX_LOGGED) {
        snprintf(logged_store[nlogged], sizeof(logged_store[0]), "%s", key);
        logged[nlogged] = logged_store[nlogged];
        nlogged++;
    }
    log_line(tag, key, NULL);
}
static const char *store_dir_path(void)
{
    if (!store_dir[0]) {
        const char *d = getenv("YA_NVRAM_DIR");
        if (!d || !*d) d = "/yamato/nvram";
        xjoin(store_dir, sizeof(store_dir), d, "");
    }
    return store_dir;
}
static int key_path(const char *key, char *out, size_t size)
{
    const char *p;
    if (!key || !*key || key[0] == '.') return -1;
    for (p = key; *p; p++)
        if (*p == '/') return -1;
    if (xjoin(out, size, store_dir_path(), "/") != 0) return -1;
    if (xjoin(out + xstrlen(out), size - xstrlen(out), key, "") != 0) return -1;
    return 0;
}
static int listed(const char *dir, const char *key)
{
    char path[600];
    const char *d = getenv(dir);
    if (!d || !*d || !key || !*key || key[0] == '.') return 0;
    if (strchr(key, '/')) return 0;
    if (xjoin(path, sizeof(path), d, "/") != 0) return 0;
    if (xjoin(path + xstrlen(path), sizeof(path) - xstrlen(path), key, "") != 0) return 0;
    return access(path, F_OK) == 0;
}
static int key_unset(const char *key)
{
    return listed("YA_NVRAM_UNSET", key);
}
static int key_kept(const char *key)
{
    const char *on;
    if (!listed("YA_NVRAM_KEEP", key)) return 0;
    on = getenv("YA_NVRAM_KEEP_ON");
    return !on || !*on || access(on, F_OK) == 0;
}
static char *missing(const char *key)
{
    const char *m = getenv("YA_NVRAM_MISSING");
    log_key("MISS", key);
    if (m && m[0] == 'n') return NULL;
    pool_idx = (pool_idx + 1) % NBUF;
    pool[pool_idx][0] = 0;
    return pool[pool_idx];
}
static char trace_keys[512];
static int trace_checked;
static int trace_wanted(const char *key)
{
    const char *p, *e;
    size_t kl;
    if (!trace_checked) {
        const char *t = getenv("YA_NVRAM_TRACE");
        trace_checked = 1;
        if (t) xjoin(trace_keys, sizeof(trace_keys), t, "");
    }
    if (!trace_keys[0]) return 0;
    if (trace_keys[0] == '1' && !trace_keys[1]) return 1;
    kl = strlen(key);
    for (p = trace_keys; *p;) {
        for (e = p; *e && *e != ','; e++) {
        }
        if ((size_t)(e - p) == kl && __builtin_memcmp(p, key, kl) == 0) return 1;
        p = *e ? e + 1 : e;
    }
    return 0;
}
static void log_write(const char *tag, const char *key, const char *value)
{
    if (trace_wanted(key)) log_line(tag, key, value);
}
static long read_raw(const char *key, char *buf, size_t size)
{
    char path[512];
    int fd;
    long n = 0;
    if (key_path(key, path, sizeof(path)) != 0) return -1;
    fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    for (;;) {
        ssize_t r = read(fd, buf + n, size - (size_t)n);
        if (r < 0) {
            n = -1;
            break;
        }
        if (r == 0) break;
        n += r;
        if ((size_t)n >= size) break;
    }
    close(fd);
    return n;
}
char *nvram_get(const char *key)
{
    char *buf;
    long n;
    struct value_slot *vs;
#ifdef __mips__
    if (!key)
        __asm__("move %0, $a1" : "=r"(key));
#endif
    pool_idx = (pool_idx + 1) % NBUF;
    buf = pool[pool_idx];
    n = key ? read_raw(key, buf, BUFSZ - 1) : -1;
    if (n < 0) return key_unset(key) ? NULL : missing(key);
    buf[n] = 0;
    vs = value_slot(key, 1);
    if (vs) {
        if ((size_t)n + 1 > vs->cap) {
            char *fresh = arena_alloc((size_t)n + 1);
            if (!fresh) return buf;
            vs->val = fresh;
            vs->cap = ((size_t)n + 1 + 15) & ~(size_t)15;
        }
        __builtin_memcpy(vs->val, buf, (size_t)n + 1);
        return vs->val;
    }
    return buf;
}
int nvram_get_int(const char *key)
{
    char *v = nvram_get(key);
    int r = 0, neg = 0;
    if (!v) return 0;
    while (*v == ' ' || *v == '\t') v++;
    if (*v == '-') {
        neg = 1;
        v++;
    } else if (*v == '+') {
        v++;
    }
    while (*v >= '0' && *v <= '9') r = r * 10 + (*v++ - '0');
    return neg ? -r : r;
}
int nvram_set(const char *key, const char *value)
{
    char path[512];
    int fd;
    size_t n;
    if (key_path(key, path, sizeof(path)) != 0) return -1;
    if (key_kept(key)) {
        log_write("KEEP", key, value);
        return 0;
    }
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -1;
    n = value ? xstrlen(value) : 0;
    if (n && write(fd, value, n) != (ssize_t)n) {
        close(fd);
        return -1;
    }
    close(fd);
    log_write("SET", key, value);
    return 0;
}
int nvram_set_int(const char *key, const int value)
{
    char buf[16];
    unsigned v = value < 0 ? (unsigned)(-value) : (unsigned)value;
    int i = (int)sizeof(buf) - 1;
    buf[i] = 0;
    do {
        buf[--i] = (char)('0' + v % 10);
        v /= 10;
    } while (v && i > 1);
    if (value < 0) buf[--i] = '-';
    return nvram_set(key, buf + i);
}
int nvram_unset(const char *key)
{
    char path[512];
    if (key_path(key, path, sizeof(path)) != 0) return -1;
    if (key_kept(key)) {
        log_write("KEEP", key, NULL);
        return 0;
    }
    if (unlink(path) != 0) return -1;
    log_write("UNSET", key, NULL);
    return 0;
}
int nvram_get_buf(const char *key, void *buf, size_t len)
{
    char tmp[BUFSZ];
    long n = read_raw(key, tmp, sizeof(tmp));
    if (n < 0) {
        log_key("MISS", key);
        return -1;
    }
    if ((size_t)n > len) n = (long)len;
    __builtin_memcpy(buf, tmp, (size_t)n);
    return (int)n;
}
int nvram_set_buf(const char *key, const void *buf, size_t len)
{
    char path[512];
    int fd;
    if (key_path(key, path, sizeof(path)) != 0) return -1;
    if (key_kept(key)) {
        log_write("KEEP", key, NULL);
        return 0;
    }
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -1;
    if (len && write(fd, buf, len) != (ssize_t)len) {
        close(fd);
        return -1;
    }
    close(fd);
    return 0;
}
int nvram_getall(char *buf, int count)
{
    DIR *d;
    struct dirent *de;
    int used = 0;
    d = opendir(store_dir_path());
    if (!d) return -1;
    while ((de = readdir(d)) != NULL && used < count) {
        char tmp[BUFSZ];
        long n;
        size_t kl;
        if (de->d_name[0] == '.') continue;
        kl = xstrlen(de->d_name);
        n = read_raw(de->d_name, tmp, sizeof(tmp));
        if (n < 0) continue;
        if ((long)kl + n + 2 > (long)(count - used)) break;
        __builtin_memcpy(buf + used, de->d_name, kl);
        buf[used + kl] = '=';
        if (n > 0) __builtin_memcpy(buf + used + kl + 1, tmp, (size_t)n);
        buf[used + kl + 1 + n] = 0;
        used += (int)kl + (int)n + 2;
    }
    closedir(d);
    return used;
}
int nvram_init(void) { return 0; }
int nvram_open(void) { return 0; }
void nvram_close(void) {}
int nvram_commit(void) { return 0; }
int nvram_load(void) { return 0; }
int nvram_save(void) { return 0; }
char *nvram_safe_get(const char *key) { return nvram_get(key); }
char *nvram_default_get(const char *key, const char *default_value)
{
    char *v = nvram_get(key);
    if (v && *v) return v;
    return (char *)default_value;
}
char *acosNvramConfig_get(const char *key) { return nvram_get(key); }
int acosNvramConfig_set(const char *key, const char *value) { return nvram_set(key, value); }
int acosNvramConfig_get_int(const char *key) { return nvram_get_int(key); }
int acosNvramConfig_set_int(const char *key, int value) { return nvram_set_int(key, value); }
int acosNvramConfig_unset(const char *key) { return nvram_unset(key); }
int acosNvramConfig_match(const char *key, const char *value)
{
    char *v = nvram_get(key);
    return v && value && strcmp(v, value) == 0;
}
