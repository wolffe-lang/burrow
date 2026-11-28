/* Test-only no-pty witness. TERM is self-raised only on a forwarded 0x03.
 * No handler is installed and no other process or group is signalled. */
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int refuse(const char *why) {
    printf("TERM_REFUSED %s\n", why);
    return 90;
}

static long long milliseconds(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return -1;
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

int main(int argc, char **argv) {
    struct sigaction action;
    sigset_t mask;
    struct pollfd input;
    unsigned char byte;
    long long end;
    int fd, count;
    if (argc != 2 || strlen(argv[1]) != 24 || strspn(argv[1], "0123456789abcdef") != 24)
        return refuse("nonce");
    if (isatty(0) || isatty(1) || isatty(2)) return refuse("stdio-is-tty");
    fd = open("/dev/tty", O_RDONLY | O_NOCTTY);
    if (fd >= 0) {
        close(fd);
        return refuse("controlling-terminal");
    }
    if (errno != ENXIO) return refuse("controlling-terminal-query");
    if (sigaction(SIGTERM, NULL, &action) != 0 || action.sa_handler != SIG_DFL)
        return refuse("term-not-default");
    if (sigprocmask(SIG_BLOCK, NULL, &mask) != 0 || sigismember(&mask, SIGTERM) != 0)
        return refuse("term-blocked");
    end = milliseconds();
    if (end < 0) return refuse("clock");
    end += 10000;
    printf("TERM_READY %s pid=%ld no_pty=1 default=1 unblocked=1\n", argv[1], (long)getpid());
    if (fflush(stdout) != 0) return 90;
    input.fd = 0;
    input.events = POLLIN;
    input.revents = 0;
    for (;;) {
        long long now = milliseconds();
        if (now < 0) return refuse("clock");
        if (now >= end) break;
        count = poll(&input, 1, (int)(end - now));
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) return refuse("poll");
        if (count == 0) break;
        if (read(0, &byte, 1) != 1 || byte != 0x03) return refuse("wrong-or-absent-byte");
        printf("TERM_SELF_RAISE %s pid=%ld byte=03 signal=TERM\n", argv[1], (long)getpid());
        if (fflush(stdout) != 0) return 90;
        (void)raise(SIGTERM);
        puts("TERM_RETURNED");
        return 92;
    }
    puts("TERM_DEADLINE");
    return 91;
}
