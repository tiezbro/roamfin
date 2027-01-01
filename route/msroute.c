/* Darwin IPv4 split routes. No shell invocation, no route change or flush.
 * SDK: net/route.h; Darwin uses 4-byte sockaddr padding (even on arm64).
 * See apple-oss-distributions/xnu bsd/net/rtsock.c and bsd/net/route.c.
 */
#define _DARWIN_C_SOURCE
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/route.h>
#include <arpa/inet.h>
#include <errno.h>
#include <err.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <poll.h>
#include <time.h>

#define TAG (RTF_UP | RTF_STATIC | RTF_GATEWAY | RTF_PROTO1 | RTF_PROTO2)
#define FORBIDDEN                                                                                       \
    (RTF_IFSCOPE | RTF_WASCLONED | RTF_LLINFO | RTF_BLACKHOLE | RTF_REJECT | RTF_MODIFIED | RTF_DYNAMIC)
#define LIMIT 32768
struct key {
    uint32_t dst;
    unsigned bits;
}; /* host byte order */
struct entry {
    struct key key;
    uint32_t gw;
    unsigned index;
    int flags;
    uint32_t ifa; /* Live RTA_IFA, not part of the ownership ledger. */
};
struct table {
    size_t n;
    struct entry rows[LIMIT];
};
static struct table current;
static uint32_t physical_ip;

static int compare(const void *x, const void *y) {
    const struct entry *a = x, *b = y;
    if (a->key.dst != b->key.dst) return a->key.dst < b->key.dst ? -1 : 1;
    return (int)a->key.bits - (int)b->key.bits;
}
static void sort_table(struct table *t) { qsort(t->rows, t->n, sizeof(struct entry), compare); }
static struct entry *lookup(const struct table *t, struct key key) {
    const struct entry e = {.key = key};
    return bsearch(&e, t->rows, t->n, sizeof e, compare);
}
static void push(struct table *t, struct entry e) {
    if (t->n >= LIMIT) errx(1, "too many routes");
    t->rows[t->n++] = e;
}
static uint32_t mask(unsigned n) { return n ? UINT32_MAX << (32 - n) : 0; }
static bool parse_ip(const char *s, uint32_t *out) {
    struct in_addr a;
    if (inet_pton(AF_INET, s, &a) != 1) return false;
    *out = ntohl(a.s_addr);
    return true;
}
static bool parse_prefix(const char *s, struct key *key) {
    char ip[INET_ADDRSTRLEN];
    const char *slash = strchr(s, '/');
    if (!slash || slash == s || (size_t)(slash - s) >= sizeof ip) return false;
    size_t n = (size_t)(slash - s);
    memcpy(ip, s, n);
    ip[n] = 0;
    const char *len = slash + 1;
    if (!*len || strlen(len) > 2 || strspn(len, "0123456789") != strlen(len)) return false;
    unsigned b = (unsigned)atoi(len);
    uint32_t addr;
    if (b < 8 || b > 32 || !parse_ip(ip, &addr) || (addr & ~mask(b))) return false;
    /* Reject overlaps, not just addresses inside a reserved prefix. */
    static const struct key deny[] = {
        {0, 8},           {0x0a000000, 8},  {0x64400000, 10}, {0x7f000000, 8},  {0xa9fe0000, 16},
        {0xac100000, 12}, {0xc0000000, 24}, {0xc0000200, 24}, {0xc0586300, 24}, {0xc0a80000, 16},
        {0xc6120000, 15}, {0xc6336400, 24}, {0xcb007100, 24}, {0xe0000000, 3}};
    for (size_t i = 0; i < sizeof deny / sizeof *deny; i++)
        if (!((addr ^ deny[i].dst) & mask(b < deny[i].bits ? b : deny[i].bits))) return false;
    *key = (struct key){addr, b};
    return true;
}
static bool owned(const struct entry *e, const struct entry *expected) {
    return e && expected && !compare(e, expected) && e->index == expected->index &&
           e->gw == expected->gw && (e->flags & (TAG | FORBIDDEN)) == TAG &&
           !!(e->flags & RTF_HOST) == (expected->key.bits == 32);
}
/* An obsolete source address makes a route unusable, but still ours to remove. */
static bool matches(const struct entry *actual, const struct entry *wanted) {
    return owned(actual, wanted) && actual->ifa == physical_ip;
}

/* Read compact AF_UNSPEC masks, including a zero-length mask for default. */
static bool decode(const struct rt_msghdr *h, size_t len, struct entry *e) {
    if (len < sizeof *h || h->rtm_msglen > len || h->rtm_msglen < sizeof *h ||
        h->rtm_version != RTM_VERSION || !(h->rtm_addrs & RTA_DST))
        return false;
    const uint8_t *p = (const uint8_t *)(h + 1);
    size_t left = h->rtm_msglen - sizeof *h;
    uint32_t ip[RTAX_IFA + 1] = {0};
    for (int i = 0; i <= RTAX_IFA; i++) {
        if (!(h->rtm_addrs & (1 << i))) continue;
        if (left < 4) return false;
        size_t l = p[0], padded = l ? (l + 3) & ~(size_t)3 : 4;
        if (padded > left || (!i && (l < 8 || p[1] != AF_INET))) return false;
        if ((i == RTAX_NETMASK && l > 4) || (l >= 8 && p[1] == AF_INET)) {
            uint32_t v = 0;
            memcpy(&v, p + 4, l >= 8 ? 4 : l - 4);
            ip[i] = ntohl(v);
        }
        p += padded;
        left -= padded;
    }
    unsigned n = (h->rtm_flags & RTF_HOST) ? 32 : (unsigned)__builtin_popcount(ip[2]);
    if (n < 32 && ip[2] != mask(n)) return false;
    *e = (struct entry){{ip[0], n}, ip[1], h->rtm_index, h->rtm_flags, ip[RTAX_IFA]};
    return true;
}
struct message {
    struct rt_msghdr h;
    struct sockaddr_in addr[4];
};
static void field(struct message *m, int which, uint32_t value) {
    struct sockaddr_in a = {.sin_len = sizeof a, .sin_family = AF_INET, .sin_addr.s_addr = htonl(value)};
    m->addr[__builtin_popcount((unsigned)m->h.rtm_addrs)] = a;
    m->h.rtm_addrs |= which;
    m->h.rtm_msglen += sizeof a;
}
static struct message encode(struct entry e, int op, int seq) {
    struct message m = {.h = {.rtm_msglen = sizeof m.h,
                              .rtm_version = RTM_VERSION,
                              .rtm_type = op,
                              .rtm_flags = TAG,
                              .rtm_index = e.index,
                              .rtm_pid = getpid(),
                              .rtm_seq = seq}};
    field(&m, RTA_DST, e.key.dst);
    if (op != RTM_GET) field(&m, RTA_GATEWAY, e.gw);
    if (e.key.bits == 32)
        m.h.rtm_flags |= RTF_HOST;
    else
        field(&m, RTA_NETMASK, mask(e.key.bits));
    if (op == RTM_ADD && physical_ip) field(&m, RTA_IFA, physical_ip);
    return m;
}
static void refresh(void);
static int mutate(const struct entry *, int);
static void save_state(const struct table *);

static int prune(const struct table *old, const struct table *wanted) {
    for (size_t i = 0; i < old->n; i++) {
        const struct entry *e = &old->rows[i];
        const struct entry *actual = lookup(&current, e->key);
        if (!owned(actual, e)) continue;
        if (wanted && matches(actual, lookup(wanted, e->key))) continue;
        int rc = mutate(e, RTM_DELETE);
        if (rc && rc != ESRCH) {
            warnx("delete: %s", strerror(rc));
            return rc;
        }
    }
    if (old->n) refresh();
    /* ESRCH may refer to a failed GET. Never discard the only record of a stale route. */
    for (size_t i = 0; i < old->n; i++) {
        const struct entry *e = &old->rows[i];
        const struct entry *actual = lookup(&current, e->key);
        if (wanted && matches(actual, lookup(wanted, e->key))) continue;
        if (owned(actual, e)) {
            warnx("removal not confirmed; retaining ledger");
            return EBUSY;
        }
    }
    return 0;
}
/* Coverage is independent of ownership. A pre-existing prefix may be
 * usable without being ours. Check the final dump, including more-specific
 * routes which can override even a correctly installed managed prefix.
 * Both tables are sorted and wanted prefixes are disjoint. */
static int report_coverage(const struct table *wanted, const struct table *plan) {
    size_t covered = 0, j = 0;
    for (size_t i = 0; i < wanted->n; ++i) {
        const struct entry *w = &wanted->rows[i];
        while (j < current.n && compare(&current.rows[j], w) < 0) ++j;
        if (j == current.n || compare(&current.rows[j], w)) continue;
        bool good = true;
        for (; j < current.n; ++j) {
            const struct entry *r = &current.rows[j];
            if ((r->key.dst & mask(w->key.bits)) != w->key.dst) break;
            if (r->gw != w->gw || r->index != w->index || !physical_ip || r->ifa != physical_ip ||
                (r->flags & (RTF_UP | RTF_GATEWAY | FORBIDDEN)) != (RTF_UP | RTF_GATEWAY) ||
                !!(r->flags & RTF_HOST) != (r->key.bits == 32) ||
                (j && !compare(r, &current.rows[j - 1]))) good = false;
        }
        if (good) ++covered;
    }
    printf("managed=%zu covered=%zu conflicts=%zu\n", plan->n, covered, wanted->n - covered);
    return covered == wanted->n ? 0 : 3;
}

/* The ledger is written before a batch, so an interrupted apply or clear can
 * always be retried. Never take ownership on the basis of flags alone. */
static int sync_routes(const struct table *wanted, const struct table *old) {
    static struct table plan, empty;
    refresh();
    if (prune(old, wanted)) return 1;
    plan.n = 0;
    unsigned kept = 0;
    for (size_t i = 0; i < wanted->n; i++) {
        struct entry e = wanted->rows[i];
        const struct entry *actual = lookup(&current, e.key);
        if (actual) {
            if (!matches(actual, &e) || !owned(actual, lookup(old, e.key))) continue;
            kept++;
        }
        push(&plan, e);
    }
    if (plan.n == kept && kept == old->n) return report_coverage(wanted, &plan);
    save_state(&plan);
    int failed = 0;
    for (size_t i = 0; i < plan.n; i++) {
        const struct entry *e = &plan.rows[i];
        if (lookup(&current, e->key)) continue;
        int rc = mutate(e, RTM_ADD);
        if (rc) {
            warnx("add failed: %s", strerror(rc));
            failed = 1;
            break;
        }
    }
    refresh();
    for (size_t i = 0; i < plan.n && !failed; i++) {
        const struct entry *e = &plan.rows[i];
        if (!matches(lookup(&current, e->key), e)) {
            warnx("post-apply verification failed");
            failed = 1;
        }
    }
    if (failed) {
        if (!prune(&plan, NULL)) save_state(&empty);
        return 1;
    }
    return report_coverage(wanted, &plan);
}

#ifndef MS_TEST
static int fd = -1, queryfd = -1, statefd = -1, seq;
static uint32_t gateway;
static unsigned physical_index;
static bool looking_for_gateway;

static void refresh(void) {
    int mib[] = {CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_DUMP, 0};
    size_t n = 0;
    if (sysctl(mib, 6, NULL, &n, NULL, 0) < 0) err(1, "read route table size");
    n += 65536;
    char *buf = malloc(n);
    if (!buf || sysctl(mib, 6, buf, &n, NULL, 0) < 0) err(1, "read route table");
    current.n = 0;
    for (size_t i = 0; i < n;) {
        struct rt_msghdr *h = (void *)(buf + i);
        if (n - i < sizeof *h || h->rtm_msglen < sizeof *h || h->rtm_msglen > n - i)
            errx(1, "invalid route message");
        struct entry e;
        if (decode(h, n - i, &e)) {
            if (looking_for_gateway && !e.key.bits && e.gw == gateway &&
                (e.flags & (RTF_GATEWAY | RTF_UP)) == (RTF_GATEWAY | RTF_UP)) {
                char name[IF_NAMESIZE];
                if (if_indextoname(e.index, name) && !strncmp(name, "en", 2)) physical_index = e.index;
            }
            if (!(e.flags & RTF_IFSCOPE)) push(&current, e);
        }
        i += h->rtm_msglen;
    }
    free(buf);
    sort_table(&current);
}
/* Like Darwin route(8), writes use the synchronous write result and only
 * GET reads a response. Broadcast echo delivery is not an ACK. The batch
 * is verified against NET_RT_DUMP by sync_routes()/prune(). */
static int request(struct entry e, int op, struct entry *reply) {
    if ((op == RTM_GET) != (reply != NULL)) return EINVAL;
    if (op == RTM_ADD && queryfd >= 0) {
        close(queryfd);
        queryfd = -1;
    }
    if (op == RTM_GET && queryfd < 0) {
        queryfd = socket(PF_ROUTE, SOCK_RAW, AF_INET);
        if (queryfd < 0) return errno;
    }
    const int s = op == RTM_GET ? queryfd : fd;
    struct message m = encode(e, op, ++seq);
    ssize_t written = write(s, &m, m.h.rtm_msglen);
    if (written < 0) return errno;
    if (written != m.h.rtm_msglen) return EIO;
    if (op != RTM_GET) return 0;
    const uint64_t deadline = clock_gettime_nsec_np(CLOCK_MONOTONIC) + 1000000000ULL;
    union {
        struct rt_msghdr h;
        unsigned char buf[4096];
    } ack;
    for (;;) {
        uint64_t now = clock_gettime_nsec_np(CLOCK_MONOTONIC);
        if (now >= deadline) return ETIMEDOUT;
        struct pollfd p = {.fd = s, .events = POLLIN};
        int rc = poll(&p, 1, (int)((deadline - now + 999999)/1000000));
        if (rc == 0) return ETIMEDOUT;
        if (rc < 0 && errno == EINTR) continue;
        if (rc < 0) return errno;
        if (!(p.revents & POLLIN)) return EIO;
        ssize_t n = recv(s, ack.buf, sizeof ack.buf, MSG_DONTWAIT);
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (n < 0) return errno;
        if (n == 0) return EIO;
        if ((size_t)n < sizeof ack.h || ack.h.rtm_pid != getpid() || ack.h.rtm_seq != seq ||
            ack.h.rtm_type != op) continue;
        if (ack.h.rtm_errno) return ack.h.rtm_errno;
        if (!decode(&ack.h, n, reply)) return EPROTO;
        return 0;
    }
}
static int mutate(const struct entry *e, int op) {
    /* XNU deletes by prefix alone. Recheck owner immediately before deletion. */
    if (op == RTM_DELETE) {
        struct entry existing = {0};
        int rc = request(*e, RTM_GET, &existing);
        if (rc) return rc;
        if (!owned(&existing, e)) return EBUSY;
    }
    return request(*e, op, NULL);
}
#define STATE_DIR "/var/db/roamfin"
#define LEDGER "msroute.ledger"
static void lock_state(void) {
    if (mkdir(STATE_DIR, 0700) && errno != EEXIST) err(1, "mkdir state");
    statefd = open(STATE_DIR, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    struct stat st;
    if (statefd < 0 || fstat(statefd, &st) < 0 || st.st_uid || st.st_mode & 022)
        errx(1, "unsafe state directory");
    int lockfd = openat(statefd, "msroute.lock", O_RDWR | O_CREAT | O_NOFOLLOW, 0600);
    if (lockfd < 0 || flock(lockfd, LOCK_EX | LOCK_NB)) err(1, "route lock");
}
static void save_state(const struct table *t) {
    if (!t->n) {
        if (unlinkat(statefd, LEDGER, 0) < 0 && errno != ENOENT) err(1, "clear state");
        return;
    }
    (void)unlinkat(statefd, LEDGER ".tmp", 0);
    int f = openat(statefd, LEDGER ".tmp", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    FILE *out = f < 0 ? NULL : fdopen(f, "w");
    if (!out) err(1, "new ledger");
    for (size_t i = 0; i < t->n; i++) {
        struct entry e = t->rows[i];
        char ip[INET_ADDRSTRLEN];
        struct in_addr a = {htonl(e.key.dst)};
        if (!inet_ntop(AF_INET, &a, ip, sizeof ip) ||
            fprintf(out, "%s/%u %u %u\n", ip, e.key.bits, e.gw, e.index) < 0)
            err(1, "write ledger");
    }
    if (fflush(out) || fsync(f) || fclose(out) || renameat(statefd, LEDGER ".tmp", statefd, LEDGER))
        err(1, "commit ledger");
}
static void load(FILE *f, struct table *t, bool ledger) {
    char *line = NULL;
    size_t cap = 0;
    ssize_t len;
    unsigned number = 0;
    while ((len = getline(&line, &cap, f)) >= 0) {
        ++number;
        if (len > 128 || memchr(line, 0, len)) errx(1, "invalid line %u", number);
        if (len && line[len - 1] == '\n') line[--len] = 0;
        if (len && line[len - 1] == '\r') line[--len] = 0;
        if (!ledger && (!*line || *line == '#')) continue;
        struct entry e = {.flags = TAG, .gw = gateway, .index = physical_index};
        if (ledger) {
            char *sep = strchr(line, ' '), c;
            if (!sep || sscanf(sep, " %u %u%c", &e.gw, &e.index, &c) != 2 || !e.index || !e.gw)
                errx(1, "invalid ledger entry");
            *sep = 0;
        }
        if (!parse_prefix(line, &e.key)) errx(1, "invalid or reserved CIDR on line %u", number);
        if (e.key.bits == 32) e.flags |= RTF_HOST;
        push(t, e);
    }
    free(line);
    if (ferror(f) || !feof(f)) err(1, "read table");
    sort_table(t);
    for (size_t i = 1; i < t->n; i++)
        if ((t->rows[i].key.dst & mask(t->rows[i - 1].key.bits)) == t->rows[i - 1].key.dst)
            errx(1, "overlapping prefixes");
}
static void resolve_gateway(void) {
    looking_for_gateway = true;
    refresh();
    looking_for_gateway = false;
    if (!physical_index) return;
    struct ifaddrs *a;
    if (getifaddrs(&a) < 0) err(1, "getifaddrs");
    for (struct ifaddrs *it = a; it; it = it->ifa_next) {
        if (!it->ifa_addr || it->ifa_addr->sa_family != AF_INET || !it->ifa_netmask ||
            !(it->ifa_flags & IFF_UP) || if_nametoindex(it->ifa_name) != physical_index)
            continue;
        uint32_t local = ntohl(((struct sockaddr_in *)it->ifa_addr)->sin_addr.s_addr);
        uint32_t m = ntohl(((struct sockaddr_in *)it->ifa_netmask)->sin_addr.s_addr);
        if (local != gateway && !((local ^ gateway) & m)) physical_ip = local;
    }
    freeifaddrs(a);
}
int main(int argc, char **argv) {
    static struct table old, wanted;
    bool clear = argc == 2 && !strcmp(argv[1], "clear");
    bool offline = argc == 5 && !strcmp(argv[4], "--offline");
    bool check = (argc == 4 || offline) && !strcmp(argv[1], "check");
    bool apply = argc == 4 && !strcmp(argv[1], "apply");
    if (!clear && !apply && !check) errx(2, "usage: msroute clear | apply cidrFile gatewayIPv4 | check cidrFile gatewayIPv4 [--offline]");
    if (!check && (geteuid() != 0 || getuid() != 0)) errx(1, "requires root");
    umask(077);
    if (!clear) {
        if (!parse_ip(argv[3], &gateway) || (gateway >> 24) == 0 || (gateway >> 24) == 127 ||
            (gateway >> 24) >= 224 || (gateway >> 16) == 0xa9fe || (gateway & mask(15)) == 0xc6120000 ||
            (gateway & mask(10)) == 0x64400000)
            errx(2, "invalid gateway");
        if (!offline) resolve_gateway();
        int file = open(argv[2], O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
        struct stat st;
        if (file < 0 || fstat(file, &st) < 0 || !S_ISREG(st.st_mode) || st.st_size > (2 << 20))
            errx(1, "invalid input file");
        FILE *in = fdopen(file, "r");
        if (!in) err(1, "read CIDR file");
        load(in, &wanted, false);
        fclose(in);
        if (!wanted.n) errx(1, "empty CIDR file");
        printf("validated=%zu gateway_available=%s interface_index=%u\n", wanted.n,
               offline ? "not-checked" : physical_ip ? "yes" : "no", physical_index);
        if (check) return 0;
        if (!physical_ip) errx(1, "gateway is not an active en* default");
    }
    lock_state();
    int f = openat(statefd, LEDGER, O_RDONLY | O_NOFOLLOW);
    if (f >= 0) {
        FILE *in = fdopen(f, "r");
        if (!in) err(1, "open ledger");
        load(in, &old, true);
        fclose(in);
    } else if (errno != ENOENT)
        err(1, "read ledger");
    if (!old.n && clear) return 0;
    fd = socket(PF_ROUTE, SOCK_RAW, 0);
    if (fd < 0) err(1, "PF_ROUTE socket");
    if (shutdown(fd, SHUT_RD) < 0) err(1, "disable route notifications");
    return sync_routes(&wanted, &old);
}
#endif
