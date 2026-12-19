// Single-purpose Linux PID 1. The console carries only PUBLIC operator inputs.
// No storage volume, shell, dynamic loader, package manager or boot-time download.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <net/route.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/reboot.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

static _Noreturn void stop(const char *reason) {
    fprintf(stderr, "OBSERVER_STOP %s\n", reason);
    reboot(RB_POWER_OFF);
    for (;;)
        pause();
}

static void load(const char *file, int optional) {
    int fd = open(file, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        stop(file);
    if (syscall(SYS_finit_module, fd, "", 0) && !(optional && errno == ENODEV))
        stop(file);
    close(fd);
}

static void disable(const char *file) {
    int fd = open(file, O_WRONLY | O_CLOEXEC);
    if (fd < 0 || write(fd, "1", 1) != 1)
        stop(file);
    close(fd);
}

static void report_events(void) {
    // This log is not authoritative. Reviewers must replay it against a
    // separately authenticated TD quote. No event can set a registry pin.
    int fd = open("/sys/firmware/acpi/tables/data/CCEL", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        puts("CCEL_MISSING");
        stop("event log required");
    }
    unsigned char chunk[64];
    int total = 0;
    ssize_t n;
    while ((n = read(fd, chunk, sizeof(chunk))) > 0) {
        if ((total += n) > 262144)
            stop("oversize CCEL");
        printf("CCEL ");
        for (int i = 0; i < n; i++)
            printf("%02x", chunk[i]);
        puts("");
    }
    if (n < 0 || !total)
        stop("invalid CCEL");
    close(fd);
    printf("CCEL_BYTES %d\n", total);
}

static void network(const char *address, const char *gateway) {
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    struct ifreq nic = {.ifr_name = "eth0"};
    struct sockaddr_in ip = {.sin_family = AF_INET};
    if (fd < 0 || inet_pton(AF_INET, address, &ip.sin_addr) != 1)
        stop("address");
    memcpy(&nic.ifr_addr, &ip, sizeof(ip));
    if (ioctl(fd, SIOCSIFADDR, &nic))
        stop("eth0");
    ip.sin_addr.s_addr = htonl(0xffffffff);
    memcpy(&nic.ifr_netmask, &ip, sizeof(ip));
    if (ioctl(fd, SIOCSIFNETMASK, &nic))
        stop("netmask");
    nic.ifr_flags = IFF_UP;
    if (ioctl(fd, SIOCSIFFLAGS, &nic))
        stop("interface up");
    struct rtentry route = {.rt_dev = "eth0", .rt_flags = RTF_UP | RTF_HOST};
    route.rt_genmask.sa_family = AF_INET;
    route.rt_gateway.sa_family = AF_INET;
    if (inet_pton(AF_INET, gateway, &ip.sin_addr) != 1)
        stop("gateway");
    memcpy(&route.rt_dst, &ip, sizeof(ip));
    if (ioctl(fd, SIOCADDRT, &route))
        stop("gateway route");
    memcpy(&route.rt_gateway, &ip, sizeof(ip));
    ip.sin_addr.s_addr = INADDR_ANY;
    memcpy(&route.rt_dst, &ip, sizeof(ip));
    route.rt_flags = RTF_UP | RTF_GATEWAY;
    if (ioctl(fd, SIOCADDRT, &route))
        stop("default route");
    close(fd);
}

static int valid(const char *value, size_t length) {
    return strlen(value) == length && strspn(value, "0123456789abcdefABCDEF") == length &&
           strspn(value, "0") < length;
}

int main(void) {
    if (getpid() != 1)
        return 1;
    setbuf(stdout, NULL);
    puts("OBSERVER_INIT_V1");
    const unsigned long ro = MS_NOSUID | MS_NODEV | MS_NOEXEC;
    if (mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID | MS_NOEXEC, NULL) ||
        mount("proc", "/proc", "proc", ro, NULL) || mount("sysfs", "/sys", "sysfs", ro, NULL) ||
        mount("configfs", "/sys/kernel/config", "configfs", ro, NULL))
        stop("mount");
    load("/gve.ko", 0);
    load("/tdx-guest.ko", 1); // The observer separately requires the tdx_guest quote provider.
    disable("/proc/sys/kernel/modules_disabled");
    disable("/proc/sys/kernel/kexec_load_disabled");
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
        stop("privileges");
    report_events();
    struct termios tty;
    if (tcgetattr(0, &tty))
        stop("console");
    tty.c_lflag &= ~(ECHO | ISIG);
    tty.c_lflag |= ICANON;
    if (tcsetattr(0, TCSANOW, &tty))
        stop("tty");
    puts("OBSERVER_INPUT registry block_hash ipv4 gateway");
    struct pollfd event = {.fd = 0, .events = POLLIN};
    if (poll(&event, 1, 180000) != 1)
        stop("input timeout");
    char line[180], registry[43] = "0x", block[67] = "0x", ip[16], gw[16], extra;
    ssize_t n = read(0, line, sizeof(line) - 1);
    if (n < 1 || line[n - 1] != '\n' || memchr(line, 0, n))
        stop("input");
    line[n] = 0;
    if (sscanf(line, "0x%40[0-9a-fA-F] 0x%64[0-9a-fA-F] %15[0-9.] %15[0-9.] %c", registry + 2,
               block + 2, ip, gw, &extra) != 4 ||
        !valid(registry + 2, 40) || !valid(block + 2, 64))
        stop("parameters");
    network(ip, gw);
    if (clearenv() || setenv("ETHEREUM_REGISTRY", registry, 1) ||
        setenv("REGISTRATION_BLOCK_HASH", block, 1))
        stop("environment");
    pid_t child = fork();
    if (child == -1)
        stop("fork");
    if (!child) {
        close(0);
        if (open("/dev/null", O_RDONLY) != 0)
            _exit(126);
        execl("/observer", "observer", (char *)NULL);
        _exit(127);
    }
    int status;
    if (waitpid(child, &status, 0) != child)
        stop("wait");
    stop(WIFEXITED(status) && WEXITSTATUS(status) == 0 ? "finished" : "observer refused");
}
