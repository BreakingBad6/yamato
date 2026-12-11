#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>
#undef errno
extern int errno __attribute__((weak));
extern int *__errno_location(void) __attribute__((weak));
static void set_errno(int e)
{
    if (__errno_location) {
        *__errno_location() = e;
    } else if (&errno) {
        errno = e;
    }
}
enum { A_ZERO, A_NULL, A_FILE, A_ENOENT, A_ENXIO };
struct ioctl_rule {
    unsigned long req;
    int any;
    long ret;
    unsigned char out[256];
    size_t out_len;
    int fill_byte;
    size_t fill_len;
};
struct stub {
    char path[256];
    int action;
    char redirect[256];
    struct ioctl_rule ioctls[32];
    int nioctl;
};
#define MAX_STUBS 256
#define FD_MAX 4096
static struct stub stubs[MAX_STUBS];
static int nstubs;
static const struct stub *fdtab[FD_MAX];
static int conf_loaded;
static char conf[65536];
static const char *conf_path(void)
{
    const char *p = getenv("YA_STUB_CONF");
    return p && *p ? p : "/yamato/stubs.conf";
}
static char *copy_str(char *dst, size_t size, const char *src, size_t n)
{
    if (n >= size) n = size - 1;
    __builtin_memcpy(dst, src, n);
    dst[n] = 0;
    return dst;
}
static struct stub *get_stub(const char *path, size_t n)
{
    int i;
    for (i = 0; i < nstubs; i++)
        if (__builtin_strlen(stubs[i].path) == n && __builtin_memcmp(stubs[i].path, path, n) == 0)
            return &stubs[i];
    if (nstubs >= MAX_STUBS) return NULL;
    copy_str(stubs[nstubs].path, sizeof(stubs[nstubs].path), path, n);
    stubs[nstubs].action = A_NULL;
    stubs[nstubs].redirect[0] = 0;
    stubs[nstubs].nioctl = 0;
    return &stubs[nstubs++];
}
static void parse_conf(void)
{
    size_t n = 0;
    int fd;
    char *line;
    conf_loaded = 1;
    fd = (int)syscall(SYS_openat, AT_FDCWD, conf_path(), O_RDONLY, 0);
    if (fd < 0) return;
    for (;;) {
        ssize_t r = read(fd, conf + n, sizeof(conf) - 1 - n);
        if (r <= 0) break;
        n += (size_t)r;
        if (n >= sizeof(conf) - 1) break;
    }
    close(fd);
    conf[n] = 0;
    line = conf;
    while (line && *line) {
        char *next = __builtin_strchr(line, '\n');
        char *p = line;
        char *kind, *path, *a1, *a2, *a3;
        if (next) *next++ = 0;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == 0 || *p == '#') {
            line = next;
            continue;
        }
        kind = p;
        p = __builtin_strchr(p, ' ');
        if (!p) break;
        *p++ = 0;
        while (*p == ' ' || *p == '\t') p++;
        path = p;
        p = __builtin_strchr(p, ' ');
        if (!p) break;
        *p++ = 0;
        while (*p == ' ' || *p == '\t') p++;
        a1 = p;
        a2 = a3 = NULL;
        p = __builtin_strchr(p, ' ');
        if (p) {
            *p++ = 0;
            while (*p == ' ' || *p == '\t') p++;
            a2 = p;
            p = __builtin_strchr(p, ' ');
            if (p) {
                *p++ = 0;
                while (*p == ' ' || *p == '\t') p++;
                a3 = p;
            }
        }
        if (__builtin_strcmp(kind, "open") == 0 && a1) {
            struct stub *s = get_stub(path, __builtin_strlen(path));
            if (!s) break;
            if (__builtin_strcmp(a1, "zero") == 0) s->action = A_ZERO;
            else if (__builtin_strcmp(a1, "null") == 0 || __builtin_strcmp(a1, "empty") == 0) s->action = A_NULL;
            else if (__builtin_strcmp(a1, "enoent") == 0) s->action = A_ENOENT;
            else if (__builtin_strcmp(a1, "enxio") == 0) s->action = A_ENXIO;
            else if (__builtin_strncmp(a1, "file:", 5) == 0) {
                s->action = A_FILE;
                copy_str(s->redirect, sizeof(s->redirect), a1 + 5, __builtin_strlen(a1 + 5));
            }
        } else if (__builtin_strcmp(kind, "ioctl") == 0 && a1 && a2) {
            struct stub *s = get_stub(path, __builtin_strlen(path));
            struct ioctl_rule *r;
            char *data;
            if (!s || s->nioctl >= (int)(sizeof(s->ioctls) / sizeof(s->ioctls[0]))) {
                line = next;
                continue;
            }
            r = &s->ioctls[s->nioctl++];
            r->any = a1[0] == '*';
            r->req = r->any ? 0 : strtoul(a1, NULL, 0);
            r->ret = strtol(a2, NULL, 0);
            r->out_len = 0;
            r->fill_len = 0;
            r->fill_byte = 0;
            data = a3;
            while (data && *data) {
                char *nxt = __builtin_strchr(data, ' ');
                if (nxt) *nxt++ = 0;
                if (__builtin_strncmp(data, "out=", 4) == 0) {
                    const char *h;
                    size_t o = 0;
                    for (h = data + 4; h[0] && h[1] && o < sizeof(r->out); h += 2) {
                        char b[3];
                        b[0] = h[0];
                        b[1] = h[1];
                        b[2] = 0;
                        r->out[o++] = (unsigned char)strtoul(b, NULL, 16);
                    }
                    r->out_len = o;
                } else if (__builtin_strncmp(data, "fill=", 5) == 0) {
                    char *colon = __builtin_strchr(data + 5, ':');
                    if (colon) {
                        *colon = 0;
                        r->fill_byte = (int)strtol(data + 5, NULL, 16);
                        r->fill_len = (size_t)strtoul(colon + 1, NULL, 0);
                        *colon = ':';
                    }
                }
                data = nxt;
            }
        }
        line = next;
    }
}
static const struct stub *find_stub(const char *path)
{
    int i;
    if (!conf_loaded) parse_conf();
    if (!path) return NULL;
    for (i = 0; i < nstubs; i++)
        if (__builtin_strcmp(stubs[i].path, path) == 0) return &stubs[i];
    return NULL;
}
static int fd_still_is(int fd, const struct stub *s)
{
    char link[64], target[512];
    const char *want;
    ssize_t n;
    snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
    n = readlink(link, target, sizeof(target) - 1);
    if (n <= 0) return 0;
    target[n] = 0;
    want = s->action == A_ZERO ? "/dev/zero" : s->action == A_FILE ? s->redirect : "/dev/null";
    return __builtin_strcmp(target, want) == 0;
}
static int open_common(int dirfd, const char *path, int flags, mode_t mode)
{
    const struct stub *s = (dirfd == AT_FDCWD) ? find_stub(path) : NULL;
    int fd, rflags;
    if (!s) {
        fd = (int)syscall(SYS_openat, dirfd, path, flags, mode);
        if (fd >= 0 && fd < FD_MAX) fdtab[fd] = NULL;
        return fd;
    }
    if (s->action == A_ENOENT) {
        set_errno(ENOENT);
        return -1;
    }
    if (s->action == A_ENXIO) {
        set_errno(ENXIO);
        return -1;
    }
    rflags = O_RDWR;
#ifdef O_LARGEFILE
    rflags |= O_LARGEFILE;
#endif
    fd = (int)syscall(SYS_openat, AT_FDCWD,
                      s->action == A_ZERO ? "/dev/zero" : s->action == A_FILE ? s->redirect : "/dev/null",
                      rflags, 0);
    if (fd < 0) {
        set_errno(ENXIO);
        return -1;
    }
    if (fd >= 0 && fd < FD_MAX) fdtab[fd] = s;
    return fd;
}
#undef open64
#undef openat64
int open(const char *path, int flags, ...)
{
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap;
        va_start(ap, flags);
        mode = va_arg(ap, mode_t);
        va_end(ap);
    }
    return open_common(AT_FDCWD, path, flags, mode);
}
int open64(const char *path, int flags, ...)
{
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap;
        va_start(ap, flags);
        mode = va_arg(ap, mode_t);
        va_end(ap);
    }
    return open_common(AT_FDCWD, path, flags | O_LARGEFILE, mode);
}
int openat(int dirfd, const char *path, int flags, ...)
{
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap;
        va_start(ap, flags);
        mode = va_arg(ap, mode_t);
        va_end(ap);
    }
    return open_common(dirfd, path, flags, mode);
}
int openat64(int dirfd, const char *path, int flags, ...)
{
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap;
        va_start(ap, flags);
        mode = va_arg(ap, mode_t);
        va_end(ap);
    }
    return open_common(dirfd, path, flags | O_LARGEFILE, mode);
}
int close(int fd)
{
    if (fd >= 0 && fd < FD_MAX) fdtab[fd] = NULL;
    return (int)syscall(SYS_close, fd);
}
int ya_ioctl(int fd, unsigned long request, ...) __asm__("ioctl");
int ya_ioctl(int fd, unsigned long request, ...)
{
    va_list ap;
    void *arg;
    const struct stub *s;
    va_start(ap, request);
    arg = va_arg(ap, void *);
    va_end(ap);
    s = (fd >= 0 && fd < FD_MAX) ? fdtab[fd] : NULL;
    if (s) {
        int i;
        if (!fd_still_is(fd, s)) {
            fdtab[fd] = NULL;
            s = NULL;
        } else {
            for (i = 0; i < s->nioctl; i++) {
                const struct ioctl_rule *r = &s->ioctls[i];
                if (!r->any && r->req != request) continue;
                if (arg) {
                    if (r->fill_len) __builtin_memset(arg, r->fill_byte, r->fill_len);
                    if (r->out_len) __builtin_memcpy(arg, r->out, r->out_len);
                }
                if (r->ret < 0) set_errno((int)-r->ret);
                return (int)r->ret;
            }
        }
    }
    return (int)syscall(SYS_ioctl, fd, request, arg);
}
