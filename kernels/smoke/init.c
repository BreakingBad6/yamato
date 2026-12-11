#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>
static void write_file(const char *path, const char *val)
{
    int fd = open(path, O_WRONLY);
    if (fd < 0)
        return;
    ssize_t w = write(fd, val, strlen(val));
    (void)w;
    close(fd);
}
int main(void)
{
    struct utsname u;
    char buf[128] = {0};
    mkdir("/proc", 0755);
    mkdir("/sys", 0755);
    mkdir("/dev", 0755);
    mkdir("/mnt", 0755);
    mkdir("/tmp", 0755);
    mount("proc", "/proc", "proc", 0, NULL);
    mount("sysfs", "/sys", "sysfs", 0, NULL);
    mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);
    mount("tmpfs", "/tmp", "tmpfs", 0, NULL);
    write_file("/proc/sys/kernel/printk", "1\n");
    uname(&u);
    printf("\nYAMATO-KERNEL-OK %s %s\n", u.machine, u.release);
    if (mount("yamato", "/mnt", "9p", 0, "trans=virtio,version=9p2000.L") == 0) {
        FILE *f = fopen("/mnt/marker", "r");
        if (f) {
            if (fgets(buf, sizeof(buf), f))
                printf("YAMATO-9P-OK %s", buf);
            else
                printf("YAMATO-9P-FAIL empty\n");
            fclose(f);
        } else {
            printf("YAMATO-9P-FAIL cannot read /mnt/marker\n");
        }
    } else {
        printf("YAMATO-9P-FAIL mount failed\n");
    }
    printf("YAMATO-SMOKE-DONE\n");
    fflush(stdout);
    sync();
    reboot(RB_POWER_OFF);
    for (;;)
        pause();
    return 0;
}
