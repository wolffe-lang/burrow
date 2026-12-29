/* Test-only DNS fixture. Only reserved .invalid names below are intercepted. */
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static void pause_ms(long ms)
{
    struct timespec left = {ms / 1000, (ms % 1000) * 1000000};
    while (nanosleep(&left, &left) < 0 && errno == EINTR) { }
}

static void note(const char *phase, const char *detail)
{
    const char *path = getenv("BURROW_DEADLINE_EVENTS");
    if (path == NULL) return;
    const int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    struct timespec now;
    if (fd < 0 || clock_gettime(CLOCK_MONOTONIC, &now) != 0) _exit(92);
    if (dprintf(fd, "%s %s %ld.%09ld\n", phase, detail,
                (long)now.tv_sec, now.tv_nsec) < 0 || close(fd) != 0) _exit(92);
}

int getaddrinfo(const char *name, const char *service, const struct addrinfo *hints,
                struct addrinfo **result)
{
    int (*real)(const char *, const char *, const struct addrinfo *, struct addrinfo **);
    real = dlsym(RTLD_NEXT, "getaddrinfo");
    if (!real) _exit(93);
    if (name == NULL || getenv("BURROW_DEADLINE_EVENTS") == NULL) {
        return real(name, service, hints, result);
    }
    if (hints != NULL && (hints->ai_flags & AI_NUMERICHOST) != 0) {
        /* POSIX: no name service is asked. It answers a literal or fails at once. */
        return real(name, service, hints, result);
    }
    if (!strcmp(name, "deadline-stall.invalid")) {
        note("resolve", "stall");
        pause_ms(4000);
        return EAI_AGAIN;
    }
    const int backlog = !strcmp(name, "deadline-backlog.invalid");
    if (backlog || !strcmp(name, "deadline-order.invalid")) {
        struct addrinfo args = {0}, *first = NULL, *second = NULL, *last;
        if (hints != NULL) args = *hints;
        args.ai_family = AF_INET;
        args.ai_flags |= AI_NUMERICHOST;
        note("resolve", backlog ? "backlog" : "ordered");
        if (!backlog) pause_ms(380);
        int rc = real(backlog ? "127.0.0.1" : "127.0.0.2", service, &args, &first);
        if (rc != 0) return rc;
        rc = real(backlog ? "127.0.0.2" : "127.0.0.1", service, &args, &second);
        if (rc != 0) { freeaddrinfo(first); return rc; }
        for (last = first; last->ai_next != NULL; last = last->ai_next) { }
        last->ai_next = second;
        *result = first;
        return 0;
    }
    return real(name, service, hints, result);
}

static _Atomic int first_failed_socket = -1;

int close(int fd)
{
    int (*real)(int) = dlsym(RTLD_NEXT, "close");
    if (!real) _exit(93);
    int expected = fd;
    if (fd >= 0 && atomic_compare_exchange_strong(&first_failed_socket, &expected, -1)) {
        note("close", "127.0.0.2");
    }
    return real(fd);
}

int connect(int fd, const struct sockaddr *address, socklen_t len)
{
    int (*real)(int, const struct sockaddr *, socklen_t);
    real = dlsym(RTLD_NEXT, "connect");
    if (!real) _exit(93);
    const char *port = getenv("BURROW_DEADLINE_PORT");
    if (port && address && len >= sizeof(struct sockaddr_in) && address->sa_family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)address;
        char text[INET_ADDRSTRLEN];
        if (ntohs(a->sin_port) == strtol(port, NULL, 10) &&
            inet_ntop(AF_INET, &a->sin_addr, text, sizeof(text))) {
            if (!strcmp(text, "127.0.0.2")) atomic_store(&first_failed_socket, fd);
            note("connect", text);
        }
    }
    return real(fd, address, len);
}
