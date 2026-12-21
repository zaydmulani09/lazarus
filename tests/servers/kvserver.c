#define _GNU_SOURCE
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/timerfd.h>
#include <sys/un.h>
#include <unistd.h>

#define NBUCKETS 4096
#define MAXCONN 1024

struct entry {
    char *key;
    char *val;
    struct entry *next;
};

struct conn {
    int fd;
    size_t len;
    char buf[4096];
};

typedef void (*cmd_fn)(struct conn *c, char *arg);

static struct entry *table[NBUCKETS];
static long counter;
static long nkeys;
static volatile long ticks;
static long timer_fires;
static int tfd = -1;
static int ufd = -1;
static pthread_mutex_t tick_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t tick_cond = PTHREAD_COND_INITIALIZER;
static struct conn *conns[MAXCONN];
static int epfd;
static FILE *logf;

static uint64_t hash(const char *s) {
    uint64_t h = 1469598103934665603ULL;
    while (*s) h = (h ^ (unsigned char)*s++) * 1099511628211ULL;
    return h;
}

static void reply(struct conn *c, const char *fmt, ...) {
    char out[4200];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(out, sizeof(out) - 1, fmt, ap);
    va_end(ap);
    out[n++] = '\n';
    ssize_t off = 0;
    while (off < n) {
        ssize_t w = write(c->fd, out + off, n - off);
        if (w <= 0) return;
        off += w;
    }
}

static struct entry *lookup(const char *k) {
    for (struct entry *e = table[hash(k) % NBUCKETS]; e; e = e->next)
        if (!strcmp(e->key, k)) return e;
    return NULL;
}

static void put(const char *k, const char *v) {
    struct entry *e = lookup(k);
    if (e) {
        free(e->val);
        e->val = strdup(v);
        return;
    }
    e = malloc(sizeof(*e));
    e->key = strdup(k);
    e->val = strdup(v);
    uint64_t b = hash(k) % NBUCKETS;
    e->next = table[b];
    table[b] = e;
    nkeys++;
}

static void cmd_set(struct conn *c, char *arg) {
    char *sp = arg ? strchr(arg, ' ') : NULL;
    if (!sp) { reply(c, "ERR usage"); return; }
    *sp = 0;
    put(arg, sp + 1);
    reply(c, "OK");
}

static void cmd_get(struct conn *c, char *arg) {
    struct entry *e = arg ? lookup(arg) : NULL;
    reply(c, "%s", e ? e->val : "NIL");
}

static void cmd_incr(struct conn *c, char *arg) {
    (void)arg;
    reply(c, "%ld", ++counter);
}

static void cmd_fill(struct conn *c, char *arg) {
    long n = arg ? atol(arg) : 0;
    char k[64], v[128];
    for (long i = 0; i < n; i++) {
        snprintf(k, sizeof(k), "key:%ld", i);
        snprintf(v, sizeof(v), "value-%ld-%ld", i, i * 7919);
        put(k, v);
    }
    reply(c, "OK %ld", nkeys);
}

static void cmd_digest(struct conn *c, char *arg) {
    (void)arg;
    uint64_t d = 0;
    for (int i = 0; i < NBUCKETS; i++)
        for (struct entry *e = table[i]; e; e = e->next)
            d += hash(e->key) * 31 + hash(e->val);
    reply(c, "keys=%ld counter=%ld digest=%016llx", nkeys, counter, (unsigned long long)d);
}

static void cmd_ticks(struct conn *c, char *arg) {
    (void)arg;
    pthread_mutex_lock(&tick_lock);
    long t = ticks;
    pthread_mutex_unlock(&tick_lock);
    reply(c, "%ld", t);
}

static void cmd_timers(struct conn *c, char *arg) {
    (void)arg;
    reply(c, "%ld", timer_fires);
}

static void cmd_pid(struct conn *c, char *arg) {
    (void)arg;
    reply(c, "%d", getpid());
}

static void cmd_log(struct conn *c, char *arg) {
    if (logf) {
        fprintf(logf, "%s\n", arg ? arg : "");
        fflush(logf);
    }
    reply(c, "OK");
}

__attribute__((noinline)) static void poke(volatile int *p, int v) {
    *p = v;
}

static void cmd_crash(struct conn *c, char *arg) {
    (void)arg;
    (void)c;
    poke(NULL, 42);
}

static void cmd_abort(struct conn *c, char *arg) {
    (void)c;
    assert(arg == (char *)1);
}

struct cmd {
    const char *name;
    cmd_fn fn;
};

static struct cmd cmds[] = {
    {"SET", cmd_set}, {"GET", cmd_get}, {"INCR", cmd_incr}, {"FILL", cmd_fill},
    {"DIGEST", cmd_digest}, {"TICKS", cmd_ticks}, {"TIMERS", cmd_timers}, {"PID", cmd_pid}, {"LOG", cmd_log},
    {"CRASH", cmd_crash}, {"ABORT", cmd_abort}, {NULL, NULL},
};

__attribute__((noinline)) static void dispatch(struct conn *c, char *line) {
    char *arg = strchr(line, ' ');
    if (arg) *arg++ = 0;
    for (struct cmd *m = cmds; m->name; m++)
        if (!strcasecmp(m->name, line)) { m->fn(c, arg); return; }
    reply(c, "ERR unknown");
}

static void drop(struct conn *c) {
    epoll_ctl(epfd, EPOLL_CTL_DEL, c->fd, NULL);
    close(c->fd);
    if (c->fd < MAXCONN) conns[c->fd] = NULL;
    free(c);
}

__attribute__((noinline)) static void on_readable(struct conn *c) {
    ssize_t n = read(c->fd, c->buf + c->len, sizeof(c->buf) - 1 - c->len);
    if (n <= 0) {
        if (n < 0 && errno == EAGAIN) return;
        drop(c);
        return;
    }
    c->len += n;
    c->buf[c->len] = 0;
    char *nl;
    while ((nl = strchr(c->buf, '\n'))) {
        *nl = 0;
        if (nl > c->buf && nl[-1] == '\r') nl[-1] = 0;
        dispatch(c, c->buf);
        size_t used = nl + 1 - c->buf;
        memmove(c->buf, nl + 1, c->len - used + 1);
        c->len -= used;
    }
    if (c->len >= sizeof(c->buf) - 1) c->len = 0;
}

static void on_accept(int lfd) {
    for (;;) {
        int fd = accept4(lfd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd < 0) return;
        if (fd >= MAXCONN) { close(fd); continue; }
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        struct conn *c = calloc(1, sizeof(*c));
        c->fd = fd;
        conns[fd] = c;
        struct epoll_event ev = {.events = EPOLLIN, .data.fd = fd};
        epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev);
    }
}

static void *ticker(void *arg) {
    (void)arg;
    for (;;) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_nsec += 50 * 1000000;
        if (ts.tv_nsec >= 1000000000) { ts.tv_sec++; ts.tv_nsec -= 1000000000; }
        pthread_mutex_lock(&tick_lock);
        pthread_cond_timedwait(&tick_cond, &tick_lock, &ts);
        ticks++;
        pthread_mutex_unlock(&tick_lock);
    }
    return NULL;
}

__attribute__((noinline)) static void event_loop(int lfd) {
    struct epoll_event evs[64];
    for (;;) {
        int n = epoll_wait(epfd, evs, 64, -1);
        if (n < 0) {
            if (errno == EINTR) continue;
            perror("epoll_wait");
            exit(1);
        }
        for (int i = 0; i < n; i++) {
            int fd = evs[i].data.fd;
            if (fd == lfd) on_accept(lfd);
            else if (fd == ufd) on_accept(ufd);
            else if (fd == tfd) {
                uint64_t n;
                if (read(tfd, &n, sizeof(n)) == sizeof(n)) timer_fires += n;
            }
            else if (fd < MAXCONN && conns[fd]) on_readable(conns[fd]);
        }
    }
}

int main(int argc, char **argv) {
    int port = 22100, threads = 0;
    const char *logpath = NULL;
    const char *unixpath = NULL;
    int timer = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--port") && i + 1 < argc) port = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--threads") && i + 1 < argc) threads = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--log") && i + 1 < argc) logpath = argv[++i];
        else if (!strcmp(argv[i], "--unix") && i + 1 < argc) unixpath = argv[++i];
        else if (!strcmp(argv[i], "--timer")) timer = 1;
    }
    signal(SIGPIPE, SIG_IGN);
    if (logpath) logf = fopen(logpath, "a");
    int lfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa = {.sin_family = AF_INET, .sin_port = htons(port)};
    inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
    if (bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) < 0) { perror("bind"); return 1; }
    listen(lfd, 128);
    epfd = epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event ev = {.events = EPOLLIN, .data.fd = lfd};
    epoll_ctl(epfd, EPOLL_CTL_ADD, lfd, &ev);
    if (unixpath) {
        ufd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        struct sockaddr_un su = {.sun_family = AF_UNIX};
        snprintf(su.sun_path, sizeof(su.sun_path), "%s", unixpath);
        unlink(unixpath);
        if (bind(ufd, (struct sockaddr *)&su, sizeof(su)) < 0) { perror("bind unix"); return 1; }
        listen(ufd, 64);
        struct epoll_event uev = {.events = EPOLLIN, .data.fd = ufd};
        epoll_ctl(epfd, EPOLL_CTL_ADD, ufd, &uev);
    }
    if (timer) {
        tfd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
        struct itimerspec its = {.it_interval = {0, 20000000}, .it_value = {0, 20000000}};
        timerfd_settime(tfd, 0, &its, NULL);
        struct epoll_event tev = {.events = EPOLLIN, .data.fd = tfd};
        epoll_ctl(epfd, EPOLL_CTL_ADD, tfd, &tev);
    }
    for (int i = 0; i < threads; i++) {
        pthread_t t;
        pthread_create(&t, NULL, ticker, NULL);
    }
    fprintf(stderr, "kvserver pid %d listening on 127.0.0.1:%d\n", getpid(), port);
    event_loop(lfd);
    return 0;
}
