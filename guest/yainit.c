#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#define YA "/yamato"
#define TOOLS_DIR "/yamato.ro"
#define LIBNVRAM YA "/lib/libnvram.so"
#define LIBYASTUB YA "/lib/libyastub.so"
#define FW_PATH "/sbin:/usr/sbin:/bin:/usr/bin:/usr/local/sbin:/usr/local/bin"
#define BOOT_CHAIN_ENDED 41
#define INIT_STABLE_SECS 20
#define BOOT_QUICK_MAX 5
#define NVRAM_KEEP_SECS 90
static int console_fd = -1;
static int log_fd = -1;
static pid_t boot_chain = -1;
static void ylog(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void ylog(const char *fmt, ...)
{
    char buf[1024];
    int n;
    va_list ap;
    va_start(ap, fmt);
    n = snprintf(buf, sizeof(buf), "[yamato] ");
    n += vsnprintf(buf + n, sizeof(buf) - (size_t)n, fmt, ap);
    va_end(ap);
    if (n < 0) n = 0;
    if (n > (int)sizeof(buf) - 1) n = (int)sizeof(buf) - 1;
    if (log_fd >= 0) {
        ssize_t w = write(log_fd, buf, (size_t)n);
        (void)w;
    }
    if (console_fd >= 0) {
        ssize_t w = write(console_fd, buf, (size_t)n);
        (void)w;
    }
}
static const char *cmdline(void)
{
    static char cmdline[4096];
    static int loaded;
    if (!loaded) {
        int fd = open("/proc/cmdline", O_RDONLY);
        ssize_t n = fd >= 0 ? read(fd, cmdline, sizeof(cmdline) - 1) : -1;
        if (fd >= 0) close(fd);
        while (n > 0 && (cmdline[n - 1] == '\n' || cmdline[n - 1] == '\r' || cmdline[n - 1] == ' ')) n--;
        cmdline[n > 0 ? (size_t)n : 0] = 0;
        loaded = 1;
    }
    return cmdline;
}
static int cmd_opt(const char *name, char *out, size_t outlen)
{
    const char *p;
    size_t nl = strlen(name);
    const char *cl = cmdline();
    for (p = cl; (p = strstr(p, name)) != NULL; p += 1) {
        const char *v, *e;
        if (p != cl && p[-1] != ' ') continue;
        if (p[nl] != '=') continue;
        v = p + nl + 1;
        e = strchr(v, ' ');
        if (out && outlen) {
            size_t n = e ? (size_t)(e - v) : strlen(v);
            if (n >= outlen) n = outlen - 1;
            memcpy(out, v, n);
            out[n] = 0;
        }
        return 1;
    }
    return 0;
}
static int cmd_flag(const char *name)
{
    const char *p;
    size_t nl = strlen(name);
    const char *cl = cmdline();
    for (p = cl; (p = strstr(p, name)) != NULL; p += 1) {
        int at_start = p == cl || p[-1] == ' ';
        int at_end = p[nl] == 0 || p[nl] == ' ';
        if (at_start && at_end) return 1;
    }
    return 0;
}
static void mkdir_ok(const char *path, mode_t mode)
{
    if (mkdir(path, mode) != 0 && errno != EEXIST)
        ylog("mkdir %s: %s\n", path, strerror(errno));
}
static void symlink_ok(const char *target, const char *link)
{
    if (symlink(target, link) != 0 && errno != EEXIST)
        ylog("symlink %s -> %s: %s\n", link, target, strerror(errno));
}
static int mount_try(const char *src, const char *dst, const char *type, unsigned long flags, const void *data)
{
    if (mount(src, dst, type, flags, data) == 0) return 0;
    if (errno != EBUSY) return -1;
    return 0;
}
static void mount_quiet(const char *src, const char *dst, const char *type, unsigned long flags, const void *data)
{
    if (mount_try(src, dst, type, flags, data) != 0)
        ylog("mount %s -> %s: %s\n", src, dst, strerror(errno));
}
static void mkdir_p(const char *path, mode_t mode)
{
    char tmp[512];
    size_t i, n;
    snprintf(tmp, sizeof(tmp), "%.480s", path);
    n = strlen(tmp);
    for (i = 1; i <= n; i++) {
        if (tmp[i] == '/' || tmp[i] == 0) {
            char c = tmp[i];
            tmp[i] = 0;
            mkdir(tmp, mode);
            tmp[i] = c;
        }
    }
}
static void mount_tmpfs_at(const char *path, const char *opts)
{
    char link[512], abs[1024], dir[512];
    char *slash;
    ssize_t n = readlink(path, link, sizeof(link) - 1);
    if (n <= 0) {
        mkdir_p(path, 01777);
        mount_quiet("tmpfs", path, "tmpfs", MS_NOSUID | MS_NODEV, opts);
        return;
    }
    link[n] = 0;
    if (link[0] == '/') {
        snprintf(abs, sizeof(abs), "%.1000s", link);
    } else {
        snprintf(dir, sizeof(dir), "%.480s", path);
        slash = strrchr(dir, '/');
        if (slash) *slash = 0;
        snprintf(abs, sizeof(abs), "%.500s/%.480s", dir, link);
    }
    mkdir_p(abs, 01777);
    mount_quiet("tmpfs", abs, "tmpfs", MS_NOSUID | MS_NODEV, opts);
}
static int run_bb(const char *applet, ...)
{
    char *argv[32];
    int argc = 1;
    va_list ap;
    pid_t pid;
    int status = -1;
    char path[256];
    snprintf(path, sizeof(path), YA "/bin/%s", applet);
    argv[0] = (char *)applet;
    va_start(ap, applet);
    for (;;) {
        char *a = va_arg(ap, char *);
        if (!a || argc >= 31) break;
        argv[argc++] = a;
    }
    va_end(ap);
    argv[argc] = NULL;
    pid = fork();
    if (pid == 0) {
        int nul = open("/dev/null", O_RDWR);
        if (nul >= 0) {
            dup2(nul, 0);
            dup2(nul, 1);
            dup2(nul, 2);
            if (nul > 2) close(nul);
        }
        execv(path, argv);
        _exit(127);
    }
    if (pid > 0) waitpid(pid, &status, 0);
    if (!WIFEXITED(status)) return -1;
    return WEXITSTATUS(status);
}
static void seed_dir(const char *src, const char *dst)
{
    DIR *d = opendir(src);
    struct dirent *de;
    char sp[768], dp[768];
    struct stat st;
    if (!d) return;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        snprintf(sp, sizeof(sp), "%s/%s", src, de->d_name);
        snprintf(dp, sizeof(dp), "%s/%s", dst, de->d_name);
        if (stat(sp, &st) != 0 || !S_ISREG(st.st_mode)) continue;
        if (access(dp, F_OK) == 0) continue;
        run_bb("cp", "-f", sp, dp, (char *)NULL);
    }
    closedir(d);
}
static int file_exists_nonempty(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0;
}
static void wait_for_dev(const char *dev, int seconds)
{
    int i;
    for (i = 0; i < seconds * 10; i++) {
        if (access(dev, F_OK) == 0) return;
        usleep(100 * 1000);
    }
}
static char root_disk[64] = "";
static char share_disk[64] = "";
static int disk_by_serial(const char *serial, char *out, size_t size)
{
    static const char *names[] = {"vda", "vdb", "vdc", "vdd", "vde", "vdf", NULL};
    char path[96], buf[64];
    ssize_t n;
    size_t i;
    int fd;
    for (i = 0; names[i]; i++) {
        snprintf(path, sizeof(path), "/sys/block/%s/serial", names[i]);
        fd = open(path, O_RDONLY);
        if (fd < 0) continue;
        n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0) continue;
        buf[n] = 0;
        if (strncmp(buf, serial, strlen(serial)) == 0) {
            snprintf(out, size, "/dev/%s", names[i]);
            return 1;
        }
    }
    return 0;
}
static void find_disks(void)
{
    int i;
    for (i = 0; i < 40; i++) {
        if (!share_disk[0]) disk_by_serial("yamato-share", share_disk, sizeof(share_disk));
        if (disk_by_serial("yamato-disk0", root_disk, sizeof(root_disk))) return;
        usleep(50 * 1000);
    }
}
static int mount_firmware_root(void)
{
    static const char *try[] = {"ext2", "ext4", "squashfs", "jffs2", "cramfs", "ubifs"};
    char rootdev[128] = "", fstype[32] = "";
    unsigned long flags = 0;
    size_t i;
    if (!cmd_opt("root", rootdev, sizeof(rootdev)) || !*rootdev) return 0;
    if (cmd_flag("yamato.ro")) flags |= MS_RDONLY;
    mkdir_ok("/root", 0755);
    if (root_disk[0]) snprintf(rootdev, sizeof(rootdev), "%s", root_disk);
    wait_for_dev(rootdev, 60);
    if (cmd_opt("yamato.fstype", fstype, sizeof(fstype))) {
        if (mount(rootdev, "/root", fstype, flags, NULL) == 0) return 1;
        ylog("mount %s (%s) failed: %s\n", rootdev, fstype, strerror(errno));
        return 0;
    }
    for (i = 0; i < sizeof(try) / sizeof(try[0]); i++) {
        if (mount(rootdev, "/root", try[i], flags, NULL) == 0) {
            ylog("firmware root filesystem: %s (%s)\n", rootdev, try[i]);
            return 1;
        }
    }
    ylog("cannot mount the firmware root filesystem %s: %s\n", rootdev, strerror(errno));
    return 0;
}
static void stage1(void)
{
    int has_root;
    mkdir_ok("/proc", 0555);
    mkdir_ok("/sys", 0555);
    mkdir_ok("/dev", 0755);
    mount_quiet("proc", "/proc", "proc", MS_NOSUID | MS_NOEXEC | MS_NODEV, NULL);
    mount_quiet("sysfs", "/sys", "sysfs", MS_NOSUID | MS_NOEXEC | MS_NODEV, NULL);
    mount_quiet("devtmpfs", "/dev", "devtmpfs", MS_NOSUID, "mode=0755");
    find_disks();
    has_root = mount_firmware_root();
    mkdir_ok(YA, 0755);
    mount_quiet("tmpfs", YA, "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "mode=0755,size=16m");
    mkdir_ok(YA "/tools", 0755);
    if (mount(TOOLS_DIR, YA "/tools", NULL, MS_BIND, NULL) != 0) {
        ylog("bind-mount of the toolbox failed: %s\n", strerror(errno));
    } else {
        mount(NULL, YA "/tools", NULL, MS_BIND | MS_REMOUNT | MS_RDONLY, NULL);
    }
    symlink_ok("tools/bin", YA "/bin");
    symlink_ok("tools/lib", YA "/lib");
    symlink_ok("tools/yaagent", YA "/yaagent");
    symlink_ok("tools/yapark", YA "/yapark");
    symlink_ok("tools/boot.sh", YA "/boot.sh");
    if (has_root) {
        mkdir_ok("/root/yamato", 0755);
        mkdir_ok("/root/dev", 0755);
        mkdir_ok("/root/proc", 0555);
        mkdir_ok("/root/sys", 0555);
        if (mount(YA, "/root/yamato", NULL, MS_MOVE, NULL) != 0)
            ylog("moving /yamato failed: %s\n", strerror(errno));
        if (mount("/dev", "/root/dev", NULL, MS_MOVE, NULL) != 0)
            ylog("moving /dev failed: %s\n", strerror(errno));
        mount_quiet("proc", "/root/proc", "proc", MS_NOSUID | MS_NOEXEC | MS_NODEV, NULL);
        mount_quiet("sysfs", "/root/sys", "sysfs", MS_NOSUID | MS_NOEXEC | MS_NODEV, NULL);
        if (chroot("/root") != 0) ylog("chroot failed: %s\n", strerror(errno));
        if (chdir("/") != 0) ylog("chdir / failed: %s\n", strerror(errno));
    } else {
        ylog("no firmware root filesystem, booting the yamato environment only\n");
    }
}
static void nic_name(char *out, size_t outlen)
{
    snprintf(out, outlen, "eth0");
    cmd_opt("yamato.nic", out, outlen);
}
static int is_bridge(const char *name)
{
    char path[256];
    struct stat st;
    snprintf(path, sizeof(path), "/sys/class/net/%.15s/bridge", name);
    return stat(path, &st) == 0;
}
static int is_port_of(const char *br, const char *name)
{
    char path[300];
    snprintf(path, sizeof(path), "/sys/class/net/%.15s/brif/%.15s", br, name);
    return access(path, F_OK) == 0;
}
static int is_vlan_parent(const char *name, const char *dev)
{
    size_t n = strlen(name);
    return strncmp(dev, name, n) == 0 && dev[n] == '.';
}
static int iface_score(const char *name)
{
    char path[256], nic[32];
    struct stat st;
    DIR *d;
    struct dirent *de;
    int sc;
    if (!strcmp(name, "lo")) return -1;
    snprintf(path, sizeof(path), "/sys/class/net/%.15s/brport", name);
    if (stat(path, &st) == 0) return 0;
    if (!is_bridge(name)) return !strncmp(name, "eth", 3) ? 2 : 1;
    nic_name(nic, sizeof(nic));
    if (is_port_of(name, nic)) return 5;
    sc = 3;
    snprintf(path, sizeof(path), "/sys/class/net/%.15s/brif", name);
    d = opendir(path);
    if (d) {
        while ((de = readdir(d)) != NULL) {
            if (de->d_name[0] != '.' && is_vlan_parent(nic, de->d_name)) sc = 4;
        }
        closedir(d);
    }
    return sc;
}
static void pick_iface(char *out, size_t outlen)
{
    DIR *d;
    struct dirent *de;
    char want[64] = "", devpath[256];
    struct stat st;
    int best = -1;
    if (cmd_opt("yamato.iface", want, sizeof(want)) && *want) {
        snprintf(devpath, sizeof(devpath), "/sys/class/net/%.15s", want);
        if (stat(devpath, &st) == 0) {
            snprintf(out, outlen, "%s", want);
            return;
        }
    }
    out[0] = 0;
    d = opendir("/sys/class/net");
    if (!d) return;
    while ((de = readdir(d)) != NULL) {
        int sc = iface_score(de->d_name);
        if (sc > best || (sc >= 0 && sc == best && strcmp(de->d_name, out) < 0)) {
            snprintf(out, outlen, "%.15s", de->d_name);
            best = sc;
        }
    }
    closedir(d);
    if (best <= 0) out[0] = 0;
}
static int addr_present(const char *iface, const char *ip)
{
    struct ifaddrs *ifa = NULL, *p;
    int found = 0;
    if (getifaddrs(&ifa) != 0) return 1;
    for (p = ifa; p; p = p->ifa_next) {
        char host[NI_MAXHOST];
        if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET || strcmp(p->ifa_name, iface) != 0) continue;
        if (getnameinfo(p->ifa_addr, sizeof(struct sockaddr_in), host, sizeof(host), NULL, 0, NI_NUMERICHOST) != 0)
            continue;
        if (strcmp(host, ip) == 0) {
            found = 1;
            break;
        }
    }
    freeifaddrs(ifa);
    return found;
}
static void attach_nic(const char *br)
{
    char nic[32], path[256];
    DIR *d;
    struct dirent *de;
    int elsewhere = 0;
    if (!is_bridge(br)) return;
    nic_name(nic, sizeof(nic));
    snprintf(path, sizeof(path), "/sys/class/net/%.15s", nic);
    if (access(path, F_OK) != 0 || is_port_of(br, nic)) return;
    d = opendir("/sys/class/net");
    if (d) {
        while (!elsewhere && (de = readdir(d)) != NULL)
            if (de->d_name[0] != '.' && is_bridge(de->d_name) && is_port_of(de->d_name, nic)) elsewhere = 1;
        closedir(d);
    }
    if (elsewhere) return;
    run_bb("ip", "link", "set", nic, "master", br, (char *)NULL);
    if (!is_port_of(br, nic)) run_bb("brctl", "addif", br, nic, (char *)NULL);
    if (is_port_of(br, nic)) ylog("nic %s joined bridge %s\n", nic, br);
}
static void iface_mac(const char *iface, char *out, size_t outlen)
{
    char path[256];
    ssize_t n;
    int fd;
    out[0] = 0;
    snprintf(path, sizeof(path), "/sys/class/net/%.15s/address", iface);
    fd = open(path, O_RDONLY);
    if (fd < 0) return;
    n = read(fd, out, outlen - 1);
    close(fd);
    if (n <= 0) {
        out[0] = 0;
        return;
    }
    out[n] = 0;
    while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == ' ')) out[--n] = 0;
}
static void netwatch_child(void)
{
    char mgmt[64] = "10.0.2.15/24", ip[64], iface[64] = "", mac[64] = "";
    int announces = 0;
    char *slash;
    setsid();
    cmd_opt("yamato.mgmt", mgmt, sizeof(mgmt));
    snprintf(ip, sizeof(ip), "%s", mgmt);
    slash = strchr(ip, '/');
    if (slash) *slash = 0;
    for (;;) {
        char now[64], nowmac[64] = "";
        int announce = 0;
        pick_iface(now, sizeof(now));
        run_bb("ip", "link", "set", "lo", "up", (char *)NULL);
        if (*now && strcmp(now, iface) != 0) {
            if (*iface) run_bb("ip", "addr", "del", mgmt, "dev", iface, (char *)NULL);
            snprintf(iface, sizeof(iface), "%s", now);
            ylog("management address on %s\n", iface);
        }
        if (*now) {
            attach_nic(now);
            run_bb("ip", "link", "set", now, "up", (char *)NULL);
            if (!addr_present(now, ip)) {
                run_bb("ip", "addr", "add", mgmt, "dev", now, (char *)NULL);
                announce = 1;
            }
            iface_mac(now, nowmac, sizeof(nowmac));
            if (*nowmac && strcmp(nowmac, mac) != 0) {
                if (*mac) ylog("nic %s changed its MAC:%s → %s\n", now, mac, nowmac);
                snprintf(mac, sizeof(mac), "%s", nowmac);
                announce = 1;
            }
            if (announce) {
                run_bb("arping", "-U", "-c", "2", "-I", now, ip, (char *)NULL);
                if (announces++ < 12) ylog("gratuitous ARP for %s on %s (MAC %s)\n", ip, now, nowmac);
            }
        }
        sleep(3);
    }
}
static pid_t firmware_init_pid(void);
static void relay_handler(int sig);
static pid_t fork_in_firmware(void)
{
    char path[128];
    struct stat mine, theirs;
    pid_t fw, mid;
    int pns = -1, mnt = -1, rootfd = -1;
    if (stat("/proc/self/ns/pid", &mine) != 0) return fork();
    fw = firmware_init_pid();
    if (fw <= 0) return fork();
    snprintf(path, sizeof(path), "/proc/%d/ns/pid", (int)fw);
    if (stat(path, &theirs) != 0 || theirs.st_ino == mine.st_ino) return fork();
    pns = open(path, O_RDONLY);
    snprintf(path, sizeof(path), "/proc/%d/ns/mnt", (int)fw);
    mnt = open(path, O_RDONLY);
    snprintf(path, sizeof(path), "/proc/%d/root", (int)fw);
    rootfd = open(path, O_RDONLY | O_DIRECTORY);
    if (pns < 0 || mnt < 0 || rootfd < 0) {
        if (pns >= 0) close(pns);
        if (mnt >= 0) close(mnt);
        if (rootfd >= 0) close(rootfd);
        return fork();
    }
    mid = fork();
    if (mid != 0) {
        close(pns);
        close(mnt);
        close(rootfd);
        return mid < 0 ? -1 : mid;
    }
    if (setns(pns, CLONE_NEWPID) != 0 || setns(mnt, CLONE_NEWNS) != 0 ||
        fchdir(rootfd) != 0 || chroot(".") != 0) {
        ylog("cannot enter the firmware's pid/mount namespace: %s\n", strerror(errno));
        _exit(129);
    }
    close(pns);
    close(mnt);
    close(rootfd);
    mid = fork();
    if (mid == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        return 0;
    }
    if (mid > 0) {
        int status = 0;
        while (waitpid(mid, &status, 0) < 0 && errno == EINTR) {
        }
        if (WIFEXITED(status)) _exit(WEXITSTATUS(status));
        if (WIFSIGNALED(status)) {
            signal(WTERMSIG(status), SIG_DFL);
            raise(WTERMSIG(status));
        }
        _exit(127);
    }
    ylog("fork in the firmware's namespace failed: %s\n", strerror(errno));
    _exit(128);
}
static int have_pidns = -1;
static void probe_pidns_child(void)
{
    if (unshare(CLONE_NEWPID) == 0) _exit(0);
    _exit(1);
}
static int probe_pidns(void)
{
    pid_t pid;
    int status = 0;
    if (have_pidns < 0) {
        pid = fork();
        if (pid == 0) probe_pidns_child();
        if (pid > 0) {
            while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
            }
            have_pidns = WIFEXITED(status) && WEXITSTATUS(status) == 0;
        } else {
            have_pidns = 0;
        }
    }
    return have_pidns;
}
static int firmware_ns_state(void)
{
    if (firmware_init_pid() > 0) return 1;
    return have_pidns ? -1 : 0;
}
static int wait_firmware_ns(int wait_ms)
{
    int i, st;
    for (i = 0; i < wait_ms / 50 + 1; i++) {
        st = firmware_ns_state();
        if (st >= 0) return st;
        usleep(50 * 1000);
    }
    return -1;
}
static void console_child(void)
{
    for (;;) {
        pid_t pid;
        wait_firmware_ns(8000);
        pid = fork_in_firmware();
        if (pid == 0) {
            int fd;
            if (access("/dev/console", F_OK) != 0) {
                mkdir_p("/dev", 0755);
                mknod("/dev/console", S_IFCHR | 0600, makedev(5, 1));
            }
            setenv("PATH", YA "/bin:" FW_PATH, 1);
            setsid();
            fd = open("/dev/console", O_RDWR);
            if (fd < 0) _exit(127);
            dup2(fd, 0);
            dup2(fd, 1);
            dup2(fd, 2);
            if (fd > 2) close(fd);
            ioctl(0, TIOCSCTTY, 1);
            execl(YA "/bin/sh", "sh", "-i", (char *)NULL);
            _exit(127);
        }
        if (pid > 0) waitpid(pid, NULL, 0);
        sleep(1);
    }
}
static pid_t spawn_agent(int port)
{
    pid_t pid = fork_in_firmware();
    if (pid == 0) {
        char ports[16];
        int nul = open("/dev/null", O_RDWR);
        if (nul >= 0) {
            dup2(nul, 0);
            dup2(nul, 1);
            dup2(nul, 2);
            if (nul > 2) close(nul);
        }
        setsid();
        snprintf(ports, sizeof(ports), "%d", port);
        execl(YA "/yaagent", "yaagent", ports, (char *)NULL);
        _exit(127);
    }
    return pid;
}
static void write_text(const char *path, const char *text)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    ssize_t w;
    if (fd < 0) return;
    w = write(fd, text, strlen(text));
    (void)w;
    close(fd);
}
static void read_line(const char *path, char *out, size_t outlen)
{
    int fd = open(path, O_RDONLY);
    ssize_t n;
    out[0] = 0;
    if (fd < 0) return;
    n = read(fd, out, outlen - 1);
    close(fd);
    if (n <= 0) return;
    out[n] = 0;
    while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r')) out[--n] = 0;
}
static const char *exit_desc(int status, char *out, size_t outlen)
{
    if (WIFEXITED(status)) snprintf(out, outlen, "exit code %d", WEXITSTATUS(status));
    else if (WIFSIGNALED(status)) snprintf(out, outlen, "killed by signal %d", WTERMSIG(status));
    else snprintf(out, outlen, "status %d", status);
    return out;
}
#define ROUND_RETRY 42
static int boot_round(void)
{
    char pidbuf[32], cand[256], desc[64], skip[1024] = "";
    time_t t0, life;
    pid_t inner;
    int status = 0, have_ns;
    read_line(YA "/tmp/boot.skip", skip, sizeof(skip));
    have_ns = unshare(CLONE_NEWPID | CLONE_NEWNS) == 0;
    if (have_ns) {
        mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);
        write_text(YA "/tmp/boot.mode", "pidns\n");
    } else {
        write_text(YA "/tmp/boot.mode", "plain\n");
        ylog("cannot create a pid namespace (%s): the firmware's init runs as a plain process, its services mostly stay down\n", strerror(errno));
    }
    unlink(YA "/tmp/boot.candidate");
    inner = fork();
    if (inner == 0) {
        if (have_ns) mount_quiet("proc", "/proc", "proc", MS_NOSUID | MS_NOEXEC | MS_NODEV, NULL);
        setenv("YAMATO_SKIP", skip, 1);
        execl(YA "/bin/sh", "sh", YA "/boot.sh", (char *)NULL);
        ylog("exec " YA "/boot.sh failed: %s\n", strerror(errno));
        _exit(127);
    }
    if (inner < 0) {
        ylog("fork failed: %s\n", strerror(errno));
        sleep(5);
        return ROUND_RETRY;
    }
    snprintf(pidbuf, sizeof(pidbuf), "%d\n", (int)inner);
    write_text(YA "/tmp/init.pid", pidbuf);
    if (have_ns) ylog("boot chain runs as pid 1 of a new pid namespace (pid %d outside)\n", (int)inner);
    t0 = time(NULL);
    if (waitpid(inner, &status, 0) < 0) return ROUND_RETRY;
    life = time(NULL) - t0;
    unlink(YA "/tmp/init.pid");
    if (!have_ns) return WIFEXITED(status) ? WEXITSTATUS(status) : 125;
    if (access(YA "/tmp/reboot", F_OK) == 0) {
        unlink(YA "/tmp/reboot");
        ylog("rebooting the firmware on request\n");
        return 0;
    }
    read_line(YA "/tmp/boot.candidate", cand, sizeof(cand));
    if (life < INIT_STABLE_SECS && *cand && strlen(skip) + strlen(cand) + 2 < sizeof(skip)) {
        ylog("the firmware's init %s ended after only %ld s (%s), next candidate\n", cand, (long)life,
             exit_desc(status, desc, sizeof(desc)));
        {
            char line[1200];
            snprintf(line, sizeof(line), "%s%s%s", skip, *skip ? " " : "", cand);
            write_text(YA "/tmp/boot.skip", line);
        }
        return ROUND_RETRY;
    }
    ylog("boot chain ended: ran %ld s, %s\n", (long)life, exit_desc(status, desc, sizeof(desc)));
    return BOOT_CHAIN_ENDED;
}
static void boot_chain_child(void)
{
    setsid();
    for (;;) {
        pid_t round = fork();
        int status = 0;
        if (round == 0) _exit(boot_round());
        if (round < 0) {
            ylog("fork failed: %s\n", strerror(errno));
            sleep(5);
            continue;
        }
        while (waitpid(round, &status, 0) < 0 && errno == EINTR) {
        }
        if (WIFEXITED(status) && WEXITSTATUS(status) != ROUND_RETRY && WEXITSTATUS(status) != 0) _exit(WEXITSTATUS(status));
        if (!WIFEXITED(status)) _exit(126);
    }
}
static pid_t spawn_bootplan(void)
{
    pid_t pid = fork();
    if (pid == 0) {
        boot_chain_child();
        _exit(127);
    }
    return pid;
}
static time_t start_chain(void)
{
    time_t t0 = time(NULL);
    unlink(YA "/tmp/init.pid");
    unlink(YA "/tmp/boot.skip");
    write_text(YA "/tmp/nvram-keep.on", "1\n");
    boot_chain = spawn_bootplan();
    wait_firmware_ns(1500);
    return t0;
}
static int sigpipe[2] = {-1, -1};
static void relay_handler(int sig)
{
    unsigned char s = (unsigned char)sig;
    if (sigpipe[1] >= 0) {
        ssize_t w = write(sigpipe[1], &s, 1);
        (void)w;
    }
}
static pid_t firmware_init_pid(void)
{
    char buf[64], path[128], exe[256];
    ssize_t n;
    int fd;
    DIR *d;
    struct dirent *de;
    pid_t pid;
    fd = open(YA "/tmp/init.pid", O_RDONLY);
    if (fd >= 0) {
        n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n > 0) {
            buf[n] = 0;
            pid = (pid_t)atoi(buf);
            if (pid > 1 && kill(pid, 0) == 0) return pid;
        }
    }
    d = opendir("/proc");
    if (!d) return 0;
    while ((de = readdir(d)) != NULL) {
        long ppid = 0;
        char *rest;
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        snprintf(path, sizeof(path), "/proc/%.20s/exe", de->d_name);
        n = readlink(path, exe, sizeof(exe) - 1);
        if (n <= 0) continue;
        exe[n] = 0;
        if (strcmp(exe, "/sbin/init") != 0) continue;
        snprintf(path, sizeof(path), "/proc/%.20s/stat", de->d_name);
        fd = open(path, O_RDONLY);
        if (fd < 0) continue;
        n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0) continue;
        buf[n] = 0;
        rest = strrchr(buf, ')');
        if (rest) sscanf(rest + 1, " %*c %ld", &ppid);
        if (ppid == 1 || (boot_chain > 1 && ppid == boot_chain)) {
            closedir(d);
            return (pid_t)atoi(de->d_name);
        }
    }
    closedir(d);
    return 0;
}
static void forward_to_firmware(int sig)
{
    static int relay_logged;
    pid_t pid = firmware_init_pid();
    const char *name = "?";
    switch (sig) {
        case SIGHUP: name = "HUP"; break;
        case SIGUSR1: name = "USR1"; break;
        case SIGUSR2: name = "USR2"; break;
        case SIGALRM: name = "ALRM"; break;
        case SIGWINCH: name = "WINCH"; break;
        case SIGPWR: name = "PWR"; break;
        default: break;
    }
    if (pid <= 0) return;
    if (kill(pid, sig) == 0 && relay_logged++ < 20) {
        ylog("SIG%s sent to pid 1 from outside, relayed to the firmware's init (pid %d)%s\n", name, (int)pid, relay_logged == 20 ? " (no longer logged)" : "");
    }
}
static void mount_share(void)
{
    char dev[64] = "/dev/vdb";
    int i;
    mkdir_ok(YA "/share", 0755);
    if (share_disk[0]) snprintf(dev, sizeof(dev), "%s", share_disk);
    for (i = 0; i < 40 && access(dev, F_OK) != 0; i++) usleep(50 * 1000);
    if (mount(dev, YA "/share", "ext2", MS_RDONLY, "") == 0) {
        ylog("share disk %s mounted on " YA "/share\n", dev);
        return;
    }
    ylog("no share disk (%s), using the toolbox defaults\n", strerror(errno));
}
static void setup_dev_links(void)
{
    if (access("/dev/ttyAMA0", F_OK) == 0 && access("/dev/ttyS0", F_OK) != 0) symlink_ok("ttyAMA0", "/dev/ttyS0");
    if (access("/dev/ttyS0", F_OK) == 0 && access("/dev/ttyAMA0", F_OK) != 0) symlink_ok("ttyS0", "/dev/ttyAMA0");
}
static void setup_sysctls(void)
{
    static const struct {
        const char *path, *val;
    } kv[] = {
        {"/proc/sys/vm/overcommit_ratio", "400"},
        {"/proc/sys/net/ipv4/ip_forward", "1"},
    };
    size_t i;
    for (i = 0; i < sizeof(kv) / sizeof(kv[0]); i++) write_text(kv[i].path, kv[i].val);
}
static void quiet_kernel_console(void)
{
    write_text("/proc/sys/kernel/printk", "4 4 1 7");
}
static int preload_accepted(const char *libs)
{
    static const char *cands[] = {"/bin/busybox", "/usr/bin/busybox", "/bin/bash", "/bin/ash", "/bin/sh",
                                  "/bin/dash", "/usr/bin/env", "/bin/ls", "/bin/cat", "/bin/sleep"};
    char outpath[] = YA "/tmp/.preload-test";
    size_t i;
    int tested = 0;
    for (i = 0; i < sizeof(cands) / sizeof(cands[0]); i++) {
        int outfd, status = -1;
        pid_t pid;
        char buf[2048];
        ssize_t n;
        if (access(cands[i], X_OK) != 0) continue;
        tested = 1;
        outfd = open(outpath, O_RDWR | O_CREAT | O_TRUNC, 0600);
        if (outfd < 0) break;
        pid = fork();
        if (pid == 0) {
            int nul;
            if (outfd != 2) dup2(outfd, 2);
            nul = open("/dev/null", O_RDWR);
            if (nul >= 0) {
                dup2(nul, 0);
                dup2(nul, 1);
                if (nul > 2) close(nul);
            }
            if (outfd > 2) close(outfd);
            setenv("LD_PRELOAD", libs, 1);
            execl(cands[i], cands[i], (char *)NULL);
            _exit(126);
        }
        close(outfd);
        if (pid > 0) {
            int t;
            for (t = 0; t < 100; t++) {
                if (waitpid(pid, &status, WNOHANG) == pid) break;
                usleep(50 * 1000);
            }
            if (t >= 100) {
                kill(pid, SIGKILL);
                waitpid(pid, &status, 0);
            }
        }
        memset(buf, 0, sizeof(buf));
        outfd = open(outpath, O_RDONLY);
        n = outfd >= 0 ? read(outfd, buf, sizeof(buf) - 1) : -1;
        if (outfd >= 0) close(outfd);
        unlink(outpath);
        if (n > 0 && (strstr(buf, "libnvram") || strstr(buf, "libyastub") ||
                      strstr(buf, "Error loading shared library") || strstr(buf, "can't load library"))) {
            ylog("the firmware loader rejects the preload libraries (%s failed), LD_PRELOAD disabled\n", cands[i]);
            return 0;
        }
        return 1;
    }
    return tested;
}
static void setup_env(void)
{
    char libs[512] = "";
    struct stat st;
    setenv("PATH", FW_PATH ":" YA "/bin", 1);
    setenv("HOME", "/", 1);
    setenv("TERM", "linux", 1);
    setenv("PS1", "yamato# ", 1);
    unsetenv("LD_PRELOAD");
    unsetenv("LD_LIBRARY_PATH");
    if (cmd_flag("yamato.nopreload")) return;
    if (stat(LIBNVRAM, &st) == 0 && S_ISREG(st.st_mode)) strcat(libs, LIBNVRAM);
    if (file_exists_nonempty(YA "/stubs.conf") && stat(LIBYASTUB, &st) == 0 && S_ISREG(st.st_mode)) {
        if (*libs) strcat(libs, ":");
        strcat(libs, LIBYASTUB);
    }
    if (!*libs) return;
    if (!preload_accepted(libs)) return;
    setenv("LD_PRELOAD", libs, 1);
    setenv("YA_NVRAM_LOG", YA "/log/nvram.log", 1);
    setenv("YA_STUB_CONF", YA "/stubs.conf", 1);
    setenv("YA_NVRAM_UNSET", YA "/share/nvram-unset", 1);
    setenv("YA_NVRAM_KEEP", YA "/share/nvram-keep", 1);
    setenv("YA_NVRAM_KEEP_ON", YA "/tmp/nvram-keep.on", 1);
    {
        char trace[256] = "";
        if (cmd_opt("yamato.nvtrace", trace, sizeof(trace)) && *trace) {
            setenv("YA_NVRAM_TRACE", trace, 1);
            ylog("NVRAM write trace: %s\n", trace);
        }
    }
    ylog("LD_PRELOAD=%s\n", libs);
}
static void stage2(void)
{
    char ports[16];
    int port = 31350;
    pid_t agent = -1;
    time_t boot_started = 0, retry_at = 0, agent_waiting = 0;
    int boot_quick = 0;
    mkdir_ok(YA "/log", 0755);
    mkdir_ok(YA "/tmp", 01777);
    mkdir_ok(YA "/nvram", 0755);
    mount_quiet("tmpfs", YA "/log", "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755,size=4m");
    mount_quiet("tmpfs", YA "/tmp", "tmpfs", MS_NOSUID | MS_NODEV, "mode=1777,size=32m");
    mount_quiet("tmpfs", YA "/nvram", "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755,size=4m");
    log_fd = open(YA "/log/yainit.log", O_WRONLY | O_CREAT | O_APPEND, 0644);
    mkdir_ok("/run", 0755);
    mkdir_ok("/dev/pts", 0755);
    mkdir_ok("/dev/shm", 0755);
    mount_tmpfs_at("/tmp", "mode=1777,size=64m");
    mount_quiet("tmpfs", "/run", "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755,size=8m");
    mount_quiet("devpts", "/dev/pts", "devpts", MS_NOSUID | MS_NOEXEC, "gid=5,mode=620");
    mount_quiet("tmpfs", "/dev/shm", "tmpfs", MS_NOSUID | MS_NODEV, "mode=1777,size=32m");
    setup_dev_links();
    setup_sysctls();
    mount_share();
    seed_dir(YA "/tools/nvram", YA "/nvram");
    seed_dir(YA "/share/nvram", YA "/nvram");
    if (file_exists_nonempty(YA "/share/stubs.conf")) run_bb("cp", "-f", YA "/share/stubs.conf", YA "/stubs.conf", (char *)NULL);
    else if (file_exists_nonempty(YA "/tools/stubs.conf")) run_bb("cp", "-f", YA "/tools/stubs.conf", YA "/stubs.conf", (char *)NULL);
    if (cmd_opt("yamato.port", ports, sizeof(ports))) port = atoi(ports);
    setup_env();
    {
        char mgmt[64] = "10.0.2.15/24";
        cmd_opt("yamato.mgmt", mgmt, sizeof(mgmt));
        ylog("up: management address %s, agent port %d\n", mgmt, port);
    }
    if (fork() == 0) netwatch_child();
    have_pidns = probe_pidns();
    if (fork() == 0) console_child();
    ylog("pid namespaces %s, the firmware's init %s\n", have_pidns ? "supported" : "unsupported",
         have_pidns ? "runs as pid 1 of its own pid namespace" : "runs as a plain process, its services mostly stay down");
    quiet_kernel_console();
    boot_started = start_chain();
    signal(SIGINT, SIG_IGN);
    signal(SIGTERM, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);
    if (pipe(sigpipe) == 0) {
        static const int relayed[] = {SIGUSR1, SIGUSR2, SIGHUP, SIGALRM, SIGWINCH, SIGPWR};
        size_t i;
        fcntl(sigpipe[0], F_SETFL, O_NONBLOCK);
        fcntl(sigpipe[1], F_SETFL, O_NONBLOCK);
        for (i = 0; i < sizeof(relayed) / sizeof(relayed[0]); i++) signal(relayed[i], relay_handler);
    }
    for (;;) {
        struct pollfd p = {sigpipe[0], POLLIN, 0};
        time_t now = time(NULL);
        pid_t done;
        int status = 0;
        while ((done = waitpid(-1, &status, WNOHANG)) > 0) {
            if (done != boot_chain) continue;
            boot_chain = -1;
            if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
                ylog("boot plan done\n");
                boot_chain = -2;
            } else if (boot_quick + 1 >= BOOT_QUICK_MAX && now - boot_started < 60) {
                boot_quick++;
                boot_chain = -2;
                ylog("boot chain ended within a minute %d times, no more retries. see the log above and " YA "/log/boot.log\n",
                     boot_quick);
            } else {
                boot_quick = now - boot_started < 60 ? boot_quick + 1 : 0;
                retry_at = now + 3;
                ylog("boot chain broke (ran %ld s), retrying in 3s like a firmware reboot\n", (long)(now - boot_started));
            }
        }
        if (boot_chain == -1 && retry_at && now >= retry_at) {
            boot_started = start_chain();
            retry_at = 0;
            agent_waiting = 0;
        }
        if (access(YA "/tmp/reboot", F_OK) == 0) {
            pid_t fw = firmware_init_pid();
            if (fw > 0) {
                ylog("rebooting the firmware on request: killing its init (pid %d outside)\n", (int)fw);
                kill(fw, SIGKILL);
            } else {
                unlink(YA "/tmp/reboot");
            }
        }
        if (now - boot_started >= NVRAM_KEEP_SECS && unlink(YA "/tmp/nvram-keep.on") == 0)
            ylog("NVRAM patch protection ended\n");
        if (agent < 0) {
            if (wait_firmware_ns(0) >= 0) {
                agent = spawn_agent(port);
                agent_waiting = 0;
            } else if (!agent_waiting) {
                agent_waiting = now;
            } else if (now - agent_waiting >= 8) {
                agent = spawn_agent(port);
                agent_waiting = 0;
            }
        }
        if (sigpipe[0] < 0) {
            sleep(2);
        } else if (poll(&p, 1, 2000) > 0 && (p.revents & POLLIN)) {
            unsigned char sigs[16];
            ssize_t n = read(sigpipe[0], sigs, sizeof(sigs));
            ssize_t i;
            for (i = 0; i < n; i++) forward_to_firmware(sigs[i]);
        }
        if (agent > 0 && kill(agent, 0) != 0) agent = -1;
    }
}
int main(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    console_fd = open("/dev/console", O_RDWR);
    if (console_fd < 0) console_fd = open("/dev/null", O_WRONLY);
    ylog("yainit started\n");
    stage1();
    stage2();
    for (;;) pause();
}
