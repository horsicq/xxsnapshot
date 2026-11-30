/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* POSIX platform layer (Linux, macOS, BSD). Not built or tested on Windows. */
#ifndef _WIN32
#include "xxsnap_internal.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <spawn.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifdef __APPLE__
#include <sys/sysctl.h>
#endif

extern char **environ;

void xxsnap_platform_init(void)
{
}

const char *xxsnap_platform_os_name(void)
{
#if defined(__APPLE__)
    return "macOS";
#elif defined(__linux__)
    return "Linux";
#elif defined(__FreeBSD__)
    return "FreeBSD";
#else
    return "POSIX";
#endif
}

#ifdef __linux__
static void os_release(char *out, size_t capacity)
{
    FILE *f = fopen("/etc/os-release", "r");
    char line[512];
    if (!f) return;
    while (fgets(line, sizeof(line), f)) {
        if (!strncmp(line, "PRETTY_NAME=", 12)) {
            char *v = line + 12;
            size_t n = strlen(v);
            while (n && (v[n - 1] == '\n' || v[n - 1] == '"')) v[--n] = 0;
            if (*v == '"') ++v;
            snprintf(out, capacity, "%s", v);
            break;
        }
    }
    fclose(f);
}

static int64_t linux_boot_time(void)
{
    FILE *f = fopen("/proc/stat", "r");
    char line[256];
    int64_t t = 0;
    if (!f) return 0;
    while (fgets(line, sizeof(line), f))
        if (!strncmp(line, "btime ", 6)) {
            t = xxsnap_unix_to_filetime(strtoll(line + 6, NULL, 10), 0);
            break;
        }
    fclose(f);
    return t;
}
#endif

void xxsnap_platform_host_info(xxsnap_host_info *info, bool enable_privileges)
{
    struct utsname u;
    struct passwd pw, *res = NULL;
    char buf[4096];
    (void)enable_privileges;
    memset(info, 0, sizeof(*info));
    gethostname(info->host, sizeof(info->host) - 1);
    snprintf(info->os, sizeof(info->os), "%s", xxsnap_platform_os_name());
    if (uname(&u) == 0) {
        snprintf(info->os_version, sizeof(info->os_version), "%s", u.release);
        snprintf(info->arch, sizeof(info->arch), "%s", u.machine);
    }
#ifdef __linux__
    os_release(info->os_build, sizeof(info->os_build));
    info->boot_time = linux_boot_time();
#elif defined(__APPLE__)
    {
        size_t n = sizeof(info->os_build) - 1;
        struct timeval tv;
        size_t tn = sizeof(tv);
        int mib[2] = {CTL_KERN, KERN_BOOTTIME};
        if (sysctlbyname("kern.osproductversion", info->os_build, &n, NULL, 0) != 0) info->os_build[0] = 0;
        if (sysctl(mib, 2, &tv, &tn, NULL, 0) == 0) info->boot_time = xxsnap_unix_to_filetime(tv.tv_sec, 0);
    }
#endif
    info->elevated = geteuid() == 0;
    if (getpwuid_r(geteuid(), &pw, buf, sizeof(buf), &res) == 0 && res) snprintf(info->user, sizeof(info->user), "%s", pw.pw_name);
    snprintf(info->privileges, sizeof(info->privileges), "%s", info->elevated ? "root" : "");
}

int64_t xxsnap_platform_now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return xxsnap_unix_to_filetime((int64_t)ts.tv_sec, (int64_t)ts.tv_nsec);
}

bool xxsnap_platform_rename_replace(const char *from, const char *to)
{
    return rename(from, to) == 0;
}
bool xxsnap_platform_remove(const char *path)
{
    return unlink(path) == 0;
}

bool xxsnap_platform_exists(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0;
}

char *xxsnap_platform_temp_path(const char *suffix)
{
    static unsigned counter;
    const char *dir = getenv("TMPDIR");
    xxsnap_sb sb;
    struct timespec ts;
    if (!dir || !*dir) dir = "/tmp";
    clock_gettime(CLOCK_MONOTONIC, &ts);
    xxsnap_sb_init(&sb);
    xxsnap_sb_printf(&sb, "%s%sxxsnap-%ld-%lld-%u%s", dir, dir[strlen(dir) - 1] == '/' ? "" : "/", (long)getpid(), (long long)ts.tv_nsec, ++counter,
                     suffix ? suffix : "");
    return xxsnap_sb_take(&sb);
}

unsigned xxsnap_platform_cpu_count(void)
{
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return n > 0 ? (unsigned)n : 1u;
}

FILE *xxsnap_platform_fopen(const char *path, const char *mode)
{
    return fopen(path, mode);
}

static int64_t monotonic_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Moves fd above the standard descriptors (a caller may have closed one, so
 * pipe() could otherwise hand out 0, 1 or 2) and sets close-on-exec. */
static int high_fd(int fd)
{
    int moved;
    if (fd > 2) {
        fcntl(fd, F_SETFD, FD_CLOEXEC);
        return fd;
    }
    moved = fcntl(fd, F_DUPFD_CLOEXEC, 3);
    close(fd);
    return moved;
}

char *xxsnap_spawn_capture(const char *const *argv, size_t max_bytes, unsigned timeout_ms, int *exit_code)
{
    int fds[2], status = 0, w;
    pid_t pid;
    posix_spawn_file_actions_t actions;
    xxsnap_sb out;
    int64_t deadline;
    bool killed = false, reaped = false, eof = false, ok;
    if (exit_code) *exit_code = -1;
    if (!argv || !argv[0] || argv[0][0] != '/') return NULL;
    if (pipe(fds) != 0) return NULL;
    fds[0] = high_fd(fds[0]);
    fds[1] = high_fd(fds[1]);
    if (fds[0] < 0 || fds[1] < 0) {
        if (fds[0] >= 0) close(fds[0]);
        if (fds[1] >= 0) close(fds[1]);
        return NULL;
    }
    if (posix_spawn_file_actions_init(&actions) != 0) {
        close(fds[0]);
        close(fds[1]);
        return NULL;
    }
    /* Both pipe ends are close-on-exec; dup2 gives the child a plain stdout. */
    ok = posix_spawn_file_actions_adddup2(&actions, fds[1], 1) == 0 && posix_spawn_file_actions_addopen(&actions, 2, "/dev/null", O_WRONLY, 0) == 0 &&
         posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0) == 0;
    if (!ok || posix_spawn(&pid, argv[0], &actions, NULL, (char *const *)argv, environ) != 0) {
        posix_spawn_file_actions_destroy(&actions);
        close(fds[0]);
        close(fds[1]);
        return NULL;
    }
    posix_spawn_file_actions_destroy(&actions);
    close(fds[1]);
    xxsnap_sb_init(&out);
    deadline = monotonic_ms() + (timeout_ms ? timeout_ms : 10000);
    /* Read until EOF, then wait for the exit; the deadline covers both. */
    for (;;) {
        int64_t left = deadline - monotonic_ms();
        if (left <= 0) {
            kill(pid, SIGKILL);
            killed = true;
            break;
        }
        if (!eof) {
            struct pollfd p;
            char buf[8192];
            ssize_t n;
            int r;
            p.fd = fds[0];
            p.events = POLLIN;
            p.revents = 0;
            r = poll(&p, 1, (int)(left > 1000 ? 1000 : left));
            if (r < 0 && errno == EINTR) continue;
            if (r < 0) {
                kill(pid, SIGKILL);
                killed = true;
                break;
            }
            if (r == 0) continue;
            n = read(fds[0], buf, sizeof(buf));
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) {
                eof = true;
                continue;
            }
            if (out.size + (size_t)n > max_bytes) {
                kill(pid, SIGKILL);
                killed = true;
                break;
            }
            xxsnap_sb_append(&out, buf, (size_t)n);
            continue;
        }
        w = waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            reaped = true;
            break;
        }
        if (w < 0 && errno != EINTR) {
            kill(pid, SIGKILL);
            killed = true;
            break;
        }
        {
            struct timespec ts = {0, 20000000};
            nanosleep(&ts, NULL);
        }
    }
    close(fds[0]);
    if (!reaped) {
        while ((w = waitpid(pid, &status, 0)) < 0 && errno == EINTR) {
        }
        if (w != pid) killed = true;
    }
    if (killed || out.failed) {
        xxsnap_sb_free(&out);
        return NULL;
    }
    if (exit_code) *exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    return xxsnap_sb_take(&out);
}

#endif
