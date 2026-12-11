#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysinfo.h>
#include <sys/sysmacros.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#define DEFAULT_ROOT "/yamato"
#define MAX_LINE (96u * 1024 * 1024)
#define MAX_GET (32u * 1024 * 1024)
#define MAX_OUT (4u * 1024 * 1024)
#define MAX_ARGS 64
static const char *root = DEFAULT_ROOT;
static const char b64tab[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static size_t b64_enc_len(size_t n) { return ((n + 2) / 3) * 4; }
static void b64_encode(const unsigned char *in, size_t n, char *out)
{
    size_t i, o = 0;
    for (i = 0; i + 2 < n; i += 3) {
        unsigned v = (in[i] << 16) | (in[i + 1] << 8) | in[i + 2];
        out[o++] = b64tab[(v >> 18) & 63];
        out[o++] = b64tab[(v >> 12) & 63];
        out[o++] = b64tab[(v >> 6) & 63];
        out[o++] = b64tab[v & 63];
    }
    if (i < n) {
        unsigned v = in[i] << 16;
        if (i + 1 < n) v |= in[i + 1] << 8;
        out[o++] = b64tab[(v >> 18) & 63];
        out[o++] = b64tab[(v >> 12) & 63];
        out[o++] = (i + 1 < n) ? b64tab[(v >> 6) & 63] : '=';
        out[o++] = '=';
    }
    out[o] = 0;
}
static int b64val(int ch)
{
    if (ch >= 'A' && ch <= 'Z') return ch - 'A';
    if (ch >= 'a' && ch <= 'z') return ch - 'a' + 26;
    if (ch >= '0' && ch <= '9') return ch - '0' + 52;
    if (ch == '+') return 62;
    if (ch == '/') return 63;
    return -1;
}
static long b64_decode(const char *in, unsigned char *out, size_t outmax)
{
    unsigned v = 0;
    int bits = 0;
    size_t n = 0;
    for (; *in; in++) {
        if (*in == '=') break;
        int d = b64val((unsigned char)*in);
        if (d < 0) return -1;
        v = (v << 6) | (unsigned)d;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (n >= outmax) return -1;
            out[n++] = (v >> bits) & 0xff;
        }
    }
    return (long)n;
}
static int write_all(int fd, const void *buf, size_t n)
{
    const char *p = buf;
    while (n > 0) {
        ssize_t w = write(fd, p, n);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        p += w;
        n -= (size_t)w;
    }
    return 0;
}
static ssize_t read_line(int fd, char **pbuf, size_t *pcap)
{
    size_t len = 0, cap = *pcap;
    char *buf = *pbuf;
    for (;;) {
        if (len + 65536 + 1 > cap) {
            if (cap >= MAX_LINE + 1) return -1;
            cap = cap ? cap * 2 : 262144;
            if (cap > MAX_LINE + 1) cap = MAX_LINE + 1;
            char *nb = realloc(buf, cap);
            if (!nb) return -1;
            buf = nb;
        }
        ssize_t r = read(fd, buf + len, 65536);
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (r == 0) break;
        char *nl = memchr(buf + len, '\n', (size_t)r);
        len += (size_t)r;
        if (nl) {
            *nl = 0;
            *pbuf = buf;
            *pcap = cap;
            return (ssize_t)(nl - buf);
        }
    }
    *pbuf = buf;
    *pcap = cap;
    return -1;
}
static char *dec(const char *tok, long *len)
{
    size_t max = strlen(tok);
    unsigned char *out = malloc(max + 1);
    if (!out) return NULL;
    long n = b64_decode(tok, out, max);
    if (n < 0) {
        free(out);
        return NULL;
    }
    out[n] = 0;
    if (len) *len = n;
    return (char *)out;
}
static long arg_num(const char *tok, int base)
{
    char *t = dec(tok, NULL);
    long v = t ? strtol(t, NULL, base) : 0;
    free(t);
    return v;
}
static char nonce_field[96];
static int send_ok(int fd, const void *data, size_t dlen, const char *meta)
{
    size_t mlen = strlen(meta);
    size_t nlen = strlen(nonce_field);
    size_t need = b64_enc_len(dlen) + b64_enc_len(mlen) + 16 + nlen;
    char *buf = malloc(need);
    if (!buf) return -1;
    memcpy(buf, "OK ", 3);
    b64_encode(data, dlen, buf + 3);
    size_t o = 3 + b64_enc_len(dlen);
    buf[o++] = ' ';
    b64_encode((const unsigned char *)meta, mlen, buf + o);
    o += b64_enc_len(mlen);
    memcpy(buf + o, nonce_field, nlen);
    o += nlen;
    buf[o++] = '\n';
    buf[o] = 0;
    int rc = write_all(fd, buf, o);
    free(buf);
    return rc;
}
static int send_err(int fd, int code, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static int send_err(int fd, int code, const char *fmt, ...)
{
    char msg[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    size_t mlen = strlen(msg);
    size_t nlen = strlen(nonce_field);
    char *buf = malloc(b64_enc_len(mlen) + 32 + nlen);
    if (!buf) return -1;
    int o = snprintf(buf, 32, "ERR %d ", code);
    b64_encode((const unsigned char *)msg, mlen, buf + o);
    o += (int)b64_enc_len(mlen);
    memcpy(buf + o, nonce_field, nlen);
    o += (int)nlen;
    buf[o++] = '\n';
    buf[o] = 0;
    int rc = write_all(fd, buf, (size_t)o);
    free(buf);
    return rc;
}
static char *read_file(const char *path, size_t max, size_t *outlen, int *truncated)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) return NULL;
    size_t cap = 65536, n = 0;
    char *buf = malloc(cap);
    if (!buf) {
        close(fd);
        return NULL;
    }
    for (;;) {
        if (n == cap) {
            if (n >= max) {
                if (truncated) *truncated = 1;
                break;
            }
            char *nb = realloc(buf, cap * 2);
            if (!nb) break;
            buf = nb;
            cap *= 2;
        }
        ssize_t r = read(fd, buf + n, cap - n);
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (r == 0) break;
        n += (size_t)r;
    }
    close(fd);
    if (outlen) *outlen = n;
    return buf;
}
static const char *sh_path(void)
{
    static char path[256];
    if (!path[0]) {
        snprintf(path, sizeof(path), "%s/bin/sh", root);
        if (access(path, X_OK) != 0) {
            snprintf(path, sizeof(path), "/bin/sh");
        }
    }
    return path;
}
static int nvram_path(const char *key, char *out, size_t outlen)
{
    if (!*key || strchr(key, '/') || key[0] == '.') return -1;
    snprintf(out, outlen, "%s/nvram/%s", root, key);
    return 0;
}
static const char *ftype(mode_t m)
{
    if (S_ISREG(m)) return "f";
    if (S_ISDIR(m)) return "d";
    if (S_ISLNK(m)) return "l";
    if (S_ISCHR(m)) return "c";
    if (S_ISBLK(m)) return "b";
    if (S_ISFIFO(m)) return "p";
    if (S_ISSOCK(m)) return "s";
    return "?";
}
static int op_ping(int fd, int argc, char **a)
{
    struct utsname u;
    struct sysinfo si;
    (void)argc;
    (void)a;
    if (uname(&u) != 0) memset(&u, 0, sizeof(u));
    memset(&si, 0, sizeof(si));
    sysinfo(&si);
    char data[512];
    snprintf(data, sizeof(data), "yamato-agent/1 %s %s\n", u.machine, u.release);
    char meta[64];
    snprintf(meta, sizeof(meta), "uptime=%ld", (long)si.uptime);
    return send_ok(fd, data, strlen(data), meta);
}
static long elapsed_ms(const struct timespec *t0)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (now.tv_sec - t0->tv_sec) * 1000L + (now.tv_nsec - t0->tv_nsec) / 1000000L;
}
static const char *sig_name(int sig)
{
    switch (sig) {
    case SIGHUP: return "SIGHUP";
    case SIGINT: return "SIGINT";
    case SIGQUIT: return "SIGQUIT";
    case SIGILL: return "SIGILL";
    case SIGTRAP: return "SIGTRAP";
    case SIGABRT: return "SIGABRT";
    case SIGBUS: return "SIGBUS";
    case SIGFPE: return "SIGFPE";
    case SIGKILL: return "SIGKILL";
    case SIGUSR1: return "SIGUSR1";
    case SIGSEGV: return "SIGSEGV";
    case SIGUSR2: return "SIGUSR2";
    case SIGPIPE: return "SIGPIPE";
    case SIGALRM: return "SIGALRM";
    case SIGTERM: return "SIGTERM";
    case SIGSTOP: return "SIGSTOP";
    case SIGTSTP: return "SIGTSTP";
    case SIGCONT: return "SIGCONT";
    default: return "SIG?";
    }
}
static void watchdog(pid_t target, long timeout_ms, int notice_fd)
{
    struct timespec ts = {timeout_ms / 1000, (timeout_ms % 1000) * 1000000L};
    nanosleep(&ts, NULL);
    char c = 1;
    ssize_t ignored = write(notice_fd, &c, 1);
    (void)ignored;
    kill(-target, SIGTERM);
    ts.tv_sec = 2;
    ts.tv_nsec = 0;
    nanosleep(&ts, NULL);
    kill(-target, SIGKILL);
    _exit(0);
}
static void restore_signals(void)
{
    sigset_t empty;
    int sig;
    for (sig = 1; sig <= SIGRTMAX; sig++) signal(sig, SIG_DFL);
    sigemptyset(&empty);
    sigprocmask(SIG_SETMASK, &empty, NULL);
}
static int op_run(int fd, int argc, char **a)
{
    if (argc < 5) return send_err(fd, 400, "usage: RUN <timeout_ms> <b64cmd> <b64cwd> <b64env>");
    long timeout = arg_num(a[1], 10);
    if (timeout <= 0) timeout = 10000;
    char *cmd = dec(a[2], NULL), *cwd = dec(a[3], NULL), *envs = dec(a[4], NULL);
    if (!cmd || !cwd || !envs) {
        free(cmd); free(cwd); free(envs);
        return send_err(fd, 400, "bad base64");
    }
    char outpath[256];
    snprintf(outpath, sizeof(outpath), "%s/tmp/.ya-%ld.out", root, (long)getpid());
    int ofd = open(outpath, O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (ofd < 0) {
        free(cmd); free(cwd); free(envs);
        return send_err(fd, 500, "cannot create %s: %s", outpath, strerror(errno));
    }
    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    pid_t pid = fork();
    if (pid == 0) {
        setsid();
        restore_signals();
        if (*cwd && chdir(cwd) != 0) {
            dprintf(2, "yaagent: chdir %s: %s\n", cwd, strerror(errno));
        }
        char *s = envs;
        while (s && *s) {
            char *e = strchr(s, '\n');
            if (e) *e = 0;
            if (strchr(s, '=')) putenv(strdup(s));
            s = e ? e + 1 : NULL;
        }
        dup2(ofd, 1);
        dup2(ofd, 2);
        int zn = open("/dev/null", O_RDONLY);
        if (zn >= 0) {
            dup2(zn, 0);
            if (zn > 2) close(zn);
        }
        if (ofd > 2) close(ofd);
        setenv("PATH", "/yamato/bin:/sbin:/usr/sbin:/bin:/usr/bin:/usr/local/sbin:/usr/local/bin", 1);
        execl(sh_path(), "sh", "-c", cmd, (char *)NULL);
        dprintf(2, "yaagent: exec %s: %s\n", sh_path(), strerror(errno));
        _exit(127);
    }
    close(ofd);
    int status = 0, timed_out = 0;
    if (pid > 0) {
        int notice[2];
        if (pipe(notice) != 0) notice[0] = notice[1] = -1;
        pid_t wd = notice[0] < 0 ? -1 : fork();
        if (wd == 0) {
            close(notice[0]);
            close(fd);
            watchdog(pid, timeout, notice[1]);
        }
        if (notice[1] >= 0) close(notice[1]);
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
        }
        if (wd > 0) {
            kill(wd, SIGKILL);
            while (waitpid(wd, NULL, 0) < 0 && errno == EINTR) {
            }
        }
        char c;
        timed_out = notice[0] >= 0 && read(notice[0], &c, 1) == 1;
        if (notice[0] >= 0) close(notice[0]);
    }
    char meta[256];
    int rc = -1;
    const char *sig = "";
    if (WIFEXITED(status)) rc = WEXITSTATUS(status);
    else if (WIFSIGNALED(status)) {
        rc = 128 + WTERMSIG(status);
        sig = sig_name(WTERMSIG(status));
    }
    snprintf(meta, sizeof(meta), "rc=%d timed_out=%d duration_ms=%ld signal=%s", rc, timed_out,
             elapsed_ms(&t0), sig);
    int truncated = 0;
    size_t olen = 0;
    char *out = read_file(outpath, MAX_OUT, &olen, &truncated);
    unlink(outpath);
    int r = send_ok(fd, out ? out : "", out ? olen : 0, meta);
    free(out);
    free(cmd);
    free(cwd);
    free(envs);
    (void)truncated;
    return r;
}
static int op_put(int fd, int argc, char **a)
{
    if (argc < 4) return send_err(fd, 400, "usage: PUT <b64path> <mode> <b64data> [uid gid]");
    char *path = dec(a[1], NULL);
    long n = 0;
    char *data = dec(a[3], &n);
    if (!path || !data) {
        free(path); free(data);
        return send_err(fd, 400, "bad base64");
    }
    mode_t mode = (mode_t)arg_num(a[2], 8);
    char tmp[1024];
    snprintf(tmp, sizeof(tmp), "%s.yatmp-%ld", path, (long)getpid());
    int f = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    int rc = 0;
    if (f < 0) rc = -1;
    else {
        if (write_all(f, data, (size_t)n) != 0) rc = -1;
        close(f);
    }
    if (rc == 0) {
        if (argc >= 6) {
            uid_t u = (uid_t)arg_num(a[4], 10);
            gid_t g = (gid_t)arg_num(a[5], 10);
            if (chown(tmp, u, g) != 0) rc = -1;
        }
        if (chmod(tmp, mode) != 0) rc = -1;
    }
    if (rc == 0 && rename(tmp, path) != 0) rc = -1;
    if (rc != 0) {
        int e = errno;
        int r;
        unlink(tmp);
        r = send_err(fd, 500, "write %s: %s", path, strerror(e));
        free(path);
        free(data);
        return r;
    }
    char meta[64];
    snprintf(meta, sizeof(meta), "bytes=%ld", n);
    free(path);
    free(data);
    return send_ok(fd, "", 0, meta);
}
static int op_get(int fd, int argc, char **a)
{
    if (argc < 2) return send_err(fd, 400, "usage: GET <b64path>");
    char *path = dec(a[1], NULL);
    if (!path) return send_err(fd, 400, "bad base64");
    struct stat st;
    int r;
    if (lstat(path, &st) != 0) {
        int e = errno;
        r = send_err(fd, 404, "%s: %s", path, strerror(e));
        free(path);
        return r;
    }
    if (S_ISDIR(st.st_mode)) {
        r = send_err(fd, 400, "%s is a directory", path);
        free(path);
        return r;
    }
    size_t n = 0;
    int truncated = 0;
    char *data = read_file(path, MAX_GET, &n, &truncated);
    if (!data) {
        int e = errno;
        r = send_err(fd, 500, "read %s: %s", path, strerror(e));
        free(path);
        return r;
    }
    char meta[64];
    snprintf(meta, sizeof(meta), "bytes=%zu truncated=%d", n, truncated);
    r = send_ok(fd, data, n, meta);
    free(data);
    free(path);
    return r;
}
static int op_stat(int fd, int argc, char **a)
{
    if (argc < 2) return send_err(fd, 400, "usage: STAT <b64path>");
    char *path = dec(a[1], NULL);
    if (!path) return send_err(fd, 400, "bad base64");
    struct stat st;
    int r;
    if (lstat(path, &st) != 0) {
        int e = errno;
        r = send_err(fd, 404, "%s: %s", path, strerror(e));
        free(path);
        return r;
    }
    char meta[1024];
    snprintf(meta, sizeof(meta), "type=%s mode=%o uid=%lu gid=%lu size=%lld mtime=%lld major=%lu minor=%lu",
             ftype(st.st_mode), (unsigned)(st.st_mode & 07777), (unsigned long)st.st_uid,
             (unsigned long)st.st_gid, (long long)st.st_size, (long long)st.st_mtime,
             (unsigned long)major(st.st_rdev), (unsigned long)minor(st.st_rdev));
    r = send_ok(fd, "", 0, meta);
    free(path);
    return r;
}
static int op_ls(int fd, int argc, char **a)
{
    if (argc < 2) return send_err(fd, 400, "usage: LS <b64dir>");
    char *path = dec(a[1], NULL);
    if (!path) return send_err(fd, 400, "bad base64");
    DIR *d = opendir(path);
    if (!d) {
        int e = errno;
        int r = send_err(fd, 404, "%s: %s", path, strerror(e));
        free(path);
        return r;
    }
    size_t cap = 4096, n = 0;
    char *buf = malloc(cap);
    struct dirent *de;
    while (buf && (de = readdir(d)) != NULL) {
        char full[4096];
        snprintf(full, sizeof(full), "%s/%s", path, de->d_name);
        struct stat st;
        if (lstat(full, &st) != 0) memset(&st, 0, sizeof(st));
        char line[512];
        int l = snprintf(line, sizeof(line), "%s %05o %10lld %s\n", ftype(st.st_mode),
                         (unsigned)(st.st_mode & 07777), (long long)st.st_size, de->d_name);
        if (n + (size_t)l + 1 > cap) {
            char *nb = realloc(buf, cap * 2 + (size_t)l);
            if (!nb) break;
            buf = nb;
            cap = cap * 2 + (size_t)l;
        }
        memcpy(buf + n, line, (size_t)l);
        n += (size_t)l;
    }
    closedir(d);
    int r = send_ok(fd, buf ? buf : "", n, "");
    free(buf);
    free(path);
    return r;
}
static int op_simple_fs(int fd, int argc, char **a)
{
    const char *op = a[0];
    if (argc < 3) return send_err(fd, 400, "usage: %s <path> ...", op);
    char *p1 = dec(a[1], NULL);
    if (!p1) return send_err(fd, 400, "bad base64");
    int rc = -1;
    if (!strcmp(op, "MKDIR")) {
        rc = mkdir(p1, (mode_t)arg_num(a[2], 8));
    } else if (!strcmp(op, "RM")) {
        struct stat st;
        if (lstat(p1, &st) == 0 && S_ISDIR(st.st_mode)) rc = rmdir(p1);
        else rc = unlink(p1);
    } else if (!strcmp(op, "CHMOD")) {
        rc = chmod(p1, (mode_t)arg_num(a[2], 8));
    } else if (!strcmp(op, "MV") || !strcmp(op, "LN")) {
        if (argc < 4) {
            free(p1);
            return send_err(fd, 400, "usage: %s <a> <b>", op);
        }
        char *p2 = dec(a[2], NULL);
        if (!p2) {
            free(p1);
            return send_err(fd, 400, "bad base64");
        }
        rc = !strcmp(op, "MV") ? rename(p1, p2) : symlink(p1, p2);
        free(p2);
    }
    int e = errno;
    char what[256];
    snprintf(what, sizeof(what), "%s", op);
    free(p1);
    if (rc != 0) return send_err(fd, 500, "%s: %s", what, strerror(e));
    return send_ok(fd, "", 0, "");
}
static int op_proc(int fd, int argc, char **a)
{
    (void)argc;
    (void)a;
    DIR *d = opendir("/proc");
    if (!d) return send_err(fd, 500, "/proc: %s", strerror(errno));
    size_t cap = 16384, n = 0;
    char *buf = malloc(cap);
    struct dirent *de;
    while (buf && (de = readdir(d)) != NULL) {
        char *end;
        long pid = strtol(de->d_name, &end, 10);
        if (*end || pid <= 0) continue;
        char p[128];
        snprintf(p, sizeof(p), "/proc/%.20s/stat", de->d_name);
        size_t sl = 0;
        char *stat = read_file(p, 8192, &sl, NULL);
        if (!stat) continue;
        char *cp = strrchr(stat, ')');
        int ppid = 0;
        char state = '?';
        if (cp)
            sscanf(cp + 2, "%c %d", &state, &ppid);
        free(stat);
        snprintf(p, sizeof(p), "/proc/%.20s/cmdline", de->d_name);
        size_t cl = 0;
        char *cmd = read_file(p, 4096, &cl, NULL);
        size_t i;
        for (i = 0; cmd && i < cl; i++)
            if (cmd[i] == 0 || cmd[i] == '\n' || cmd[i] == '\r' || cmd[i] == '\t') cmd[i] = ' ';
        while (cl > 0 && cmd && cmd[cl - 1] == ' ') cmd[--cl] = 0;
        char line[4608];
        int l = snprintf(line, sizeof(line), "%ld %d %c %s\n", pid, ppid, state, cmd ? cmd : "");
        free(cmd);
        if (n + (size_t)l + 1 > cap) {
            char *nb = realloc(buf, cap * 2 + (size_t)l);
            if (!nb) break;
            buf = nb;
            cap = cap * 2 + (size_t)l;
        }
        memcpy(buf + n, line, (size_t)l);
        n += (size_t)l;
    }
    closedir(d);
    int r = send_ok(fd, buf ? buf : "", n, "");
    free(buf);
    return r;
}
static void hex_word_to_bytes(const char *hex, unsigned char *out)
{
    unsigned long w = strtoul(hex, NULL, 16);
    unsigned char b[4] = {(unsigned char)(w >> 24), (unsigned char)(w >> 16), (unsigned char)(w >> 8),
                          (unsigned char)w};
    unsigned int probe = 1;
    if (*(unsigned char *)&probe) {
        out[0] = b[3]; out[1] = b[2]; out[2] = b[1]; out[3] = b[0];
    } else {
        out[0] = b[0]; out[1] = b[1]; out[2] = b[2]; out[3] = b[3];
    }
}
static char *fmt_proc_addr(const char *addr, int v6, char *out, size_t outlen, long *port)
{
    char hexbuf[64];
    const char *colon = strrchr(addr, ':');
    if (!colon || colon == addr) return NULL;
    size_t hlen = (size_t)(colon - addr);
    if (hlen >= sizeof(hexbuf)) return NULL;
    memcpy(hexbuf, addr, hlen);
    hexbuf[hlen] = 0;
    *port = strtol(colon + 1, NULL, 16);
    if (!v6) {
        unsigned char b[4];
        hex_word_to_bytes(hexbuf, b);
        snprintf(out, outlen, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
    } else {
        unsigned char b[16];
        int w;
        if (strlen(hexbuf) != 32) return NULL;
        for (w = 0; w < 4; w++) hex_word_to_bytes(hexbuf + w * 8, b + w * 4);
        if (inet_ntop(AF_INET6, b, out, (socklen_t)outlen) == NULL) return NULL;
    }
    return out;
}
static void scan_inet(const char *path, const char *proto, char **pbuf, size_t *pcap, size_t *pn)
{
    size_t l = 0;
    char *data = read_file(path, 8u * 1024 * 1024, &l, NULL);
    if (!data) return;
    int v6 = strcmp(proto, "tcp6") == 0 || strcmp(proto, "udp6") == 0;
    int is_tcp = strncmp(proto, "tcp", 3) == 0;
    char *save = NULL;
    (void)strtok_r(data, "\n", &save);
    char *line;
    while ((line = strtok_r(NULL, "\n", &save)) != NULL) {
        char *sv = NULL;
        char *sl = strtok_r(line, " \t", &sv);
        char *local = sl ? strtok_r(NULL, " \t", &sv) : NULL;
        char *remote = local ? strtok_r(NULL, " \t", &sv) : NULL;
        char *st = remote ? strtok_r(NULL, " \t", &sv) : NULL;
        if (!st) continue;
        if (is_tcp && strcmp(st, "0A") != 0) continue;
        char addr[64];
        long port = 0;
        if (!fmt_proc_addr(local, v6, addr, sizeof(addr), &port)) continue;
        char out[256];
        int n = snprintf(out, sizeof(out), "%s %s:%ld %s\n", proto, addr, port, local);
        if (*pn + (size_t)n + 1 > *pcap) {
            char *nb = realloc(*pbuf, *pcap * 2 + (size_t)n);
            if (!nb) break;
            *pbuf = nb;
            *pcap = *pcap * 2 + (size_t)n;
        }
        memcpy(*pbuf + *pn, out, (size_t)n);
        *pn += (size_t)n;
    }
    free(data);
}
static int op_ports(int fd, int argc, char **a)
{
    (void)argc;
    (void)a;
    size_t cap = 8192, n = 0;
    char *buf = malloc(cap);
    if (!buf) return send_err(fd, 500, "oom");
    const char *net = getenv("YA_PROCNET");
    if (!net || !*net) net = "/proc/net";
    char path[256];
    static const char *const tables[] = {"tcp", "tcp6", "udp", "udp6"};
    for (size_t i = 0; i < sizeof(tables) / sizeof(tables[0]); i++) {
        snprintf(path, sizeof(path), "%s/%s", net, tables[i]);
        scan_inet(path, tables[i], &buf, &cap, &n);
    }
    size_t ul = 0;
    snprintf(path, sizeof(path), "%s/unix", net);
    char *ud = read_file(path, 4u * 1024 * 1024, &ul, NULL);
    if (ud) {
        char *save = NULL;
        (void)strtok_r(ud, "\n", &save);
        char *line;
        while ((line = strtok_r(NULL, "\n", &save)) != NULL) {
            char *sv = NULL;
            char *num = strtok_r(line, " \t", &sv);
            if (!num) continue;
            char *ref = strtok_r(NULL, " \t", &sv);
            char *proto = ref ? strtok_r(NULL, " \t", &sv) : NULL;
            char *flags = proto ? strtok_r(NULL, " \t", &sv) : NULL;
            char *type = flags ? strtok_r(NULL, " \t", &sv) : NULL;
            char *st = type ? strtok_r(NULL, " \t", &sv) : NULL;
            char *inode = st ? strtok_r(NULL, " \t", &sv) : NULL;
            char *path = inode ? strtok_r(NULL, " \t", &sv) : NULL;
            if (!path) continue;
            char out[512];
            int m = snprintf(out, sizeof(out), "unix %s flags=%s type=%s st=%s inode=%s\n", path,
                             flags ? flags : "?", type ? type : "?", st ? st : "?", inode ? inode : "?");
            if (n + (size_t)m + 1 > cap) {
                char *nb = realloc(buf, cap * 2 + (size_t)m);
                if (!nb) break;
                buf = nb;
                cap = cap * 2 + (size_t)m;
            }
            memcpy(buf + n, out, (size_t)m);
            n += (size_t)m;
        }
        free(ud);
    }
    int r = send_ok(fd, buf, n, "");
    free(buf);
    return r;
}
static int op_nvram(int fd, int argc, char **a)
{
    const char *op = a[0];
    int all = !strcmp(op, "NVALL");
    if (all || !strcmp(op, "NVLS")) {
        char dir[256];
        snprintf(dir, sizeof(dir), "%s/nvram", root);
        DIR *d = opendir(dir);
        if (!d) return send_err(fd, 500, "%s: %s", dir, strerror(errno));
        size_t cap = 4096, n = 0;
        char *buf = malloc(cap);
        struct dirent *de;
        while (buf && (de = readdir(d)) != NULL) {
            if (de->d_name[0] == '.') continue;
            size_t l = strlen(de->d_name);
            char path[1024], *data = NULL;
            size_t vn = 0;
            if (all && nvram_path(de->d_name, path, sizeof(path)) == 0)
                data = read_file(path, 4u * 1024 * 1024, &vn, NULL);
            if (n + l + vn + 3 > cap) {
                char *nb = realloc(buf, (cap + l + vn + 3) * 2);
                if (!nb) break;
                buf = nb;
                cap = (cap + l + vn + 3) * 2;
            }
            memcpy(buf + n, de->d_name, l);
            n += l;
            if (all) {
                buf[n++] = '=';
                if (data && vn) memcpy(buf + n, data, vn);
                n += vn;
            }
            buf[n++] = '\n';
            free(data);
        }
        closedir(d);
        int r = send_ok(fd, buf ? buf : "", n, "");
        free(buf);
        return r;
    }
    if (argc < 2) return send_err(fd, 400, "usage: %s <b64key> ...", op);
    char *key = dec(a[1], NULL);
    if (!key) return send_err(fd, 400, "bad base64");
    char path[1024];
    if (nvram_path(key, path, sizeof(path)) != 0) {
        free(key);
        return send_err(fd, 400, "bad nvram key");
    }
    int r;
    if (!strcmp(op, "NVGET")) {
        struct stat st;
        if (lstat(path, &st) != 0) r = send_err(fd, 404, "nvram key not set: %s", key);
        else {
            size_t n = 0;
            char *data = read_file(path, 1u * 1024 * 1024, &n, NULL);
            r = data ? send_ok(fd, data, n, "set=1") : send_err(fd, 500, "read %s: %s", path, strerror(errno));
            free(data);
        }
    } else if (!strcmp(op, "NVSET")) {
        if (argc < 3) {
            free(key);
            return send_err(fd, 400, "usage: NVSET <b64key> <b64value>");
        }
        long vn = 0;
        char *val = dec(a[2], &vn);
        if (!val) {
            free(key);
            return send_err(fd, 400, "bad base64");
        }
        int f = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (f < 0) r = send_err(fd, 500, "open %s: %s", path, strerror(errno));
        else {
            if (write_all(f, val, (size_t)vn) != 0) r = send_err(fd, 500, "write %s: %s", path, strerror(errno));
            else r = send_ok(fd, "", 0, "");
            close(f);
        }
        free(val);
    } else {
        if (unlink(path) != 0 && errno != ENOENT) r = send_err(fd, 500, "unlink %s: %s", path, strerror(errno));
        else r = send_ok(fd, "", 0, "");
    }
    free(key);
    return r;
}
static int op_kill(int fd, int argc, char **a)
{
    if (argc < 3) return send_err(fd, 400, "usage: KILL <b64pid> <b64sig>");
    char *sp = dec(a[1], NULL), *ss = dec(a[2], NULL);
    pid_t pid = sp ? (pid_t)atol(sp) : 0;
    int sig = ss ? atoi(ss) : 0;
    int r;
    free(sp);
    free(ss);
    if (!pid || sig <= 0) return send_err(fd, 400, "KILL: bad pid or signal");
    if (kill(pid, sig) != 0) r = send_err(fd, 500, "kill %ld: %s", (long)pid, strerror(errno));
    else r = send_ok(fd, "", 0, "");
    return r;
}
static int op_reboot(int fd)
{
    char path[256];
    snprintf(path, sizeof(path), "%s/tmp/reboot", root);
    int f = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (f < 0) return send_err(fd, 500, "touch %s: %s", path, strerror(errno));
    close(f);
    return send_ok(fd, "", 0, "");
}
static int handle(int fd, char *line)
{
    char *argv[MAX_ARGS];
    int argc = 0;
    char *save = line, *tok;
    while ((tok = strsep(&save, " ")) != NULL && argc < MAX_ARGS) argv[argc++] = tok;
    if (argc == 0) return send_err(fd, 400, "empty request");
    nonce_field[0] = 0;
    if (argc >= 2 && strlen(argv[argc - 1]) == 32) {
        char *t = dec(argv[argc - 1], NULL);
        if (t && !strncmp(t, "#yamato-nonce=", 14)) {
            argc--;
            snprintf(nonce_field, sizeof nonce_field, " %s", argv[argc]);
        }
        free(t);
    }
    const char *op = argv[0];
    if (!strcmp(op, "PING")) return op_ping(fd, argc, argv);
    if (!strcmp(op, "RUN")) return op_run(fd, argc, argv);
    if (!strcmp(op, "PUT")) return op_put(fd, argc, argv);
    if (!strcmp(op, "GET")) return op_get(fd, argc, argv);
    if (!strcmp(op, "STAT")) return op_stat(fd, argc, argv);
    if (!strcmp(op, "LS")) return op_ls(fd, argc, argv);
    if (!strcmp(op, "PROC")) return op_proc(fd, argc, argv);
    if (!strcmp(op, "PORTS")) return op_ports(fd, argc, argv);
    if (!strcmp(op, "NVGET") || !strcmp(op, "NVSET") || !strcmp(op, "NVDEL") || !strcmp(op, "NVLS") || !strcmp(op, "NVALL"))
        return op_nvram(fd, argc, argv);
    if (!strcmp(op, "KILL")) return op_kill(fd, argc, argv);
    if (!strcmp(op, "REBOOT")) return op_reboot(fd);
    if (!strcmp(op, "MKDIR") || !strcmp(op, "RM") || !strcmp(op, "CHMOD") || !strcmp(op, "MV") || !strcmp(op, "LN"))
        return op_simple_fs(fd, argc, argv);
    return send_err(fd, 404, "unknown op: %s", op);
}
static int find_vport(const char *name, char *out, size_t outlen)
{
    DIR *d = opendir("/sys/class/virtio-ports");
    struct dirent *de;
    if (!d) return -1;
    while ((de = readdir(d)) != NULL) {
        char p[256], buf[128];
        ssize_t n;
        int fd;
        if (de->d_name[0] == '.') continue;
        snprintf(p, sizeof(p), "/sys/class/virtio-ports/%.30s/name", de->d_name);
        fd = open(p, O_RDONLY);
        if (fd < 0) continue;
        n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0) continue;
        buf[n] = 0;
        while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == ' ')) buf[--n] = 0;
        if (strcmp(buf, name) == 0) {
            snprintf(out, outlen, "/dev/%.30s", de->d_name);
            closedir(d);
            return 0;
        }
    }
    closedir(d);
    return -1;
}
static void ensure_vport_node(const char *devpath)
{
    char syspath[256], buf[512], *p, *base;
    int fd;
    ssize_t n;
    long maj = -1, min = -1;
    if (access(devpath, F_OK) == 0) return;
    base = strrchr(devpath, '/');
    if (!base || !base[1]) return;
    snprintf(syspath, sizeof(syspath), "/sys/class/virtio-ports/%.30s/uevent", base + 1);
    fd = open(syspath, O_RDONLY);
    if (fd < 0) return;
    n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return;
    buf[n] = 0;
    for (p = buf; (p = strstr(p, "MAJOR=")) != NULL; p++) {
        if (p == buf || p[-1] == '\n') {
            maj = atol(p + 6);
            break;
        }
    }
    for (p = buf; (p = strstr(p, "MINOR=")) != NULL; p++) {
        if (p == buf || p[-1] == '\n') {
            min = atol(p + 6);
            break;
        }
    }
    if (maj < 0 || min < 0) return;
    if (mknod(devpath, S_IFCHR | 0600, makedev(maj, min)) != 0) dprintf(2, "yaagent: mknod %s: %s\n", devpath, strerror(errno));
    else dprintf(2, "yaagent: %s was gone, recreated from sysfs (%ld:%ld)\n", devpath, maj, min);
}
static void worker_init(void)
{
    signal(SIGCHLD, SIG_DFL);
}
#define NAP_MAX_MS 20
static void vport_worker(int fd)
{
    char *buf = NULL;
    size_t cap = 0;
    long nap_ms = 1;
    worker_init();
    for (;;) {
        struct pollfd p = {fd, POLLIN, 0};
        int r = poll(&p, 1, -1);
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (!(p.revents & POLLIN) || read_line(fd, &buf, &cap) < 0) {
            struct timespec pause = {0, nap_ms * 1000 * 1000L};
            nanosleep(&pause, NULL);
            nap_ms = nap_ms < NAP_MAX_MS / 2 ? nap_ms * 2 : NAP_MAX_MS;
            continue;
        }
        nap_ms = 1;
        if (handle(fd, buf) != 0) dprintf(2, "yaagent: virtio port response not delivered\n");
    }
    _exit(0);
}
int main(int argc, char **argv)
{
    int port = argc > 1 ? atoi(argv[1]) : 31350;
    const char *r = getenv("YA_ROOT");
    const char *vport = getenv("YA_VPORT");
    const char *vport_name = getenv("YA_VPORT_NAME");
    int vp = -1;
    pid_t worker = -1;
    char vppath[128];
    if (r && *r) root = r;
    if (!vport_name || !*vport_name) vport_name = "yamato";
    signal(SIGCHLD, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);
    if (vport && *vport) {
        snprintf(vppath, sizeof(vppath), "%.120s", vport);
    } else if (find_vport(vport_name, vppath, sizeof(vppath)) == 0) {
        ensure_vport_node(vppath);
    } else {
        vppath[0] = 0;
    }
    if (*vppath) {
        vp = open(vppath, O_RDWR);
        if (vp < 0) dprintf(2, "yaagent: open %s: %s\n", vppath, strerror(errno));
    }
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) {
        perror("yaagent: socket");
        return 1;
    }
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    const char *bind_addr = getenv("YA_BIND");
    if (!bind_addr || inet_aton(bind_addr, &sa.sin_addr) != 1) sa.sin_addr.s_addr = htonl(INADDR_ANY);
    sa.sin_port = htons((unsigned short)port);
    if (bind(s, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(s, 32) != 0) {
        perror("yaagent: bind");
        return 1;
    }
    fcntl(s, F_SETFL, fcntl(s, F_GETFL, 0) | O_NONBLOCK);
    for (;;) {
        struct pollfd p = {s, POLLIN, 0};
        int c, rc = poll(&p, 1, 1000);
        if (rc < 0 && errno != EINTR) {
            perror("yaagent: poll");
            struct timespec ts = {0, 100 * 1000 * 1000};
            nanosleep(&ts, NULL);
            continue;
        }
        while (rc > 0 && (p.revents & POLLIN) && (c = accept(s, NULL, NULL)) >= 0) {
            fcntl(c, F_SETFL, fcntl(c, F_GETFL, 0) & ~O_NONBLOCK);
            pid_t pid = fork();
            if (pid == 0) {
                close(s);
                if (vp >= 0) close(vp);
                worker_init();
                char *buf = NULL;
                size_t cap = 0;
                if (read_line(c, &buf, &cap) >= 0) {
                    if (handle(c, buf) != 0) dprintf(2, "yaagent: response not delivered\n");
                    free(buf);
                }
                shutdown(c, SHUT_RDWR);
                close(c);
                _exit(0);
            }
            close(c);
        }
        if (vp >= 0 && (worker <= 0 || kill(worker, 0) != 0)) {
            worker = fork();
            if (worker == 0) {
                close(s);
                vport_worker(vp);
            }
        }
    }
}
