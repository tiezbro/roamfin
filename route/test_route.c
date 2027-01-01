#define MS_TEST
#include "msroute.c"
#include <assert.h>

/* Only a synthetic routing table is writable in this build. */
static int fail_after = -1;
static bool stale_delete, wrong_source;
static unsigned added, removed, saved;
static struct table fake, journal;
static void save_state(const struct table *t) {
    ++saved;
    journal = *t;
}
static void refresh(void) {
    sort_table(&fake);
    current = fake;
}

static int mutate(const struct entry *e, int op) {
    struct entry *before = lookup(&fake, e->key);
    if (op == RTM_ADD) {
        if (fail_after == 0) return ENETUNREACH;
        if (fail_after > 0) --fail_after;
        assert(!before && lookup(&journal, e->key));
        struct message msg = encode(*e, RTM_ADD, 1);
        struct entry installed;
        assert(decode(&msg.h, msg.h.rtm_msglen, &installed));
        if (wrong_source) installed.ifa++;
        push(&fake, installed);
        ++added;
    } else {
        assert(op == RTM_DELETE && before && owned(before, e));
        if (stale_delete) return ESRCH;
        size_t at = (size_t)(before - fake.rows);
        memmove(before, before + 1, (fake.n - at - 1) * sizeof *before);
        --fake.n;
        ++removed;
    }
    if (fake.n > 1 && compare(&fake.rows[fake.n - 2], &fake.rows[fake.n - 1]) > 0) sort_table(&fake);
    return 0;
}
static struct entry route(uint32_t ip, int len, uint32_t gw) {
    struct entry e = {.key = {ip, len}, .gw = gw, .index = 6, .flags = TAG};
    if (len == 32) e.flags |= RTF_HOST;
    return e;
}

int main(void) {
    struct key k;
    assert(parse_prefix("1.1.8.0/24", &k) && k.dst == 0x01010800 && k.bits == 24);
    assert(parse_prefix("180.101.49.44/32", &k));
    const char *invalid[] = {
        "0.0.0.0/0",          "1.1.8.1/24",         "8.8.8.8",       "1.1.8.0/33",
        "1.1.8.0/-2",         "1.1.8.0/32x",        "10.0.0.0/8",    "100.64.0.0/10",
        "100.100.100.100/32", "100.0.0.0/9",        "127.0.0.1/32",  "172.16.0.0/12",
        "169.254.0.0/16",     "192.168.50.0/24",     "198.18.0.0/15", "198.18.1.4/32",
        "224.0.0.0/4",        "255.255.255.255/32", "::/0",          "8.8.8.0/24;evil",
        "1.1.1.1/",           "192.0.2.1/32"};
    for (size_t i = 0; i < sizeof invalid / sizeof *invalid; i++)
        assert(!parse_prefix(invalid[i], &k));
    uint32_t g = 0xc0a83202, h = 0x0a001101;
    struct entry a = route(0x01010800, 24, g), b = route(0xb465312c, 32, g);
    struct entry changed = a;
    changed.flags &= ~RTF_PROTO1;
    assert(!owned(&changed, &a));
    changed = a;
    changed.gw = h;
    assert(!owned(&changed, &a));
    changed = a;
    changed.index = 7;
    assert(!owned(&changed, &a));
    changed = a;
    changed.flags |= RTF_IFSCOPE;
    assert(!owned(&changed, &a));
    changed = a;
    changed.flags |= RTF_WASCLONED;
    assert(!owned(&changed, &a));
    size_t len;
    struct message msg = encode(a, RTM_ADD, 1);
    struct entry decoded;
    len = msg.h.rtm_msglen;
    assert(decode(&msg.h, len, &decoded) && decoded.key.bits == 24 && decoded.key.dst == a.key.dst &&
           decoded.gw == g);
    assert(!decode(&msg.h, len - 2, &decoded));
    msg = encode(b, RTM_ADD, 2);
    assert(decode(&msg.h, msg.h.rtm_msglen, &decoded) && decoded.key.bits == 32 &&
           decoded.key.dst == b.key.dst);
    /* Darwin dump: compact /24 mask, variable-length link address, IPv4 IFA. */
    msg = encode(a, RTM_ADD, 3);
    unsigned char *tail = (unsigned char *)&msg.addr[2];
    tail[0] = 7;
    tail[1] = AF_UNSPEC;
    memset(tail + 8, 0, 8);
    tail[8] = 8;
    tail[9] = AF_LINK;
    struct sockaddr_in src = {.sin_len = sizeof src, .sin_family = AF_INET,
                              .sin_addr.s_addr = htonl(0xc0a8320a)};
    msg.addr[3] = src;
    msg.h.rtm_addrs |= RTA_IFP | RTA_IFA;
    msg.h.rtm_msglen = sizeof msg.h + 3 * sizeof src + 16;
    assert(decode(&msg.h, msg.h.rtm_msglen, &decoded) && decoded.ifa == 0xc0a8320a &&
           !compare(&decoded, &a));
    msg.h.rtm_msglen--;
    assert(!decode(&msg.h, msg.h.rtm_msglen, &decoded));
    static struct table requested, empty;
    physical_ip = 0xc0a8320a;
    push(&requested, a);
    push(&requested, b);
    assert(sync_routes(&requested, &journal) == 0 && added == 2 && removed == 0);
    unsigned n = saved;
    assert(sync_routes(&requested, &journal) == 0 && added == 2 && removed == 0 && saved == n);
    /* DHCP renewal without a gateway or interface change, including a /32. */
    physical_ip++;
    assert(sync_routes(&requested, &journal) == 0 && added == 4 && removed == 2);
    n = saved;
    assert(!sync_routes(&requested, &journal) && added == 4 && removed == 2 && saved == n);
    requested.rows[0].gw = h;
    requested.rows[1].gw = h;
    assert(sync_routes(&requested, &journal) == 0 && added == 6 && removed == 4);
    /* The old ledger has no source column. Only the stale member should move. */
    assert(!journal.rows[0].ifa && !journal.rows[1].ifa);
    fake.rows[1].ifa--;
    stale_delete = true;
    assert(sync_routes(&requested, &journal) != 0 && journal.n == 2 && fake.n == 2);
    stale_delete = false;
    assert(!sync_routes(&requested, &journal) && added == 7 && removed == 5);
    assert(fake.rows[1].ifa == physical_ip);
    fake.rows[0].flags &= ~RTF_PROTO1;
    assert(!sync_routes(&empty, &journal) && fake.n == 1 && !journal.n);
    fake.rows[0].ifa--;
    assert(sync_routes(&requested, &journal) == 3 && fake.n == 2 && journal.n == 1);
    assert(fake.rows[0].ifa != physical_ip);
    assert(!sync_routes(&empty, &journal) && fake.n == 1 && !journal.n);
    fprintf(stderr, "[expected test injection] second add will report ENETUNREACH\n");
    fake.n = 0;
    fail_after = 1;
    assert(sync_routes(&requested, &journal) != 0 && fake.n == 0 && journal.n == 0);
    fail_after = -1;
    fprintf(stderr, "[expected test injection] kernel installed the wrong source\n");
    wrong_source = true;
    assert(sync_routes(&requested, &journal) != 0 && fake.n == 0 && journal.n == 0);
    wrong_source = false;
    /* A kill between a successful write and the next write leaves intents in the journal. */
    journal = requested;
    fake.n = 0;
    push(&fake, requested.rows[0]);
    assert(!sync_routes(&empty, &journal) && !fake.n && !journal.n);
    /* A matching tag without a journal must never be adopted. */
    struct entry foreign = requested.rows[0];
    foreign.ifa = physical_ip - 1;
    push(&fake, foreign);
    assert(!sync_routes(&empty, &journal) && fake.n == 1);
    assert(sync_routes(&requested, &journal) == 3 && fake.n == 2 && journal.n == 1);
    assert(fake.rows[0].ifa == foreign.ifa && !lookup(&journal, foreign.key));
    /* Both the fast path and the post-add path must account for skipped routes. */
    assert(sync_routes(&requested, &journal) == 3 && journal.n == 1);
    unsigned before = removed;
    fake.rows[0].ifa = physical_ip;
    fake.rows[0].flags = RTF_UP | RTF_STATIC | RTF_GATEWAY;
    assert(!sync_routes(&requested, &journal) && journal.n == 1);
    assert(!lookup(&journal, foreign.key));
    for (int i = 0; i < 4; ++i) {
        struct entry good = fake.rows[0];
        if (i == 0) fake.rows[0].gw++;
        if (i == 1) fake.rows[0].index++;
        if (i == 2) fake.rows[0].flags |= RTF_REJECT;
        if (i == 3) fake.rows[0].flags |= RTF_BLACKHOLE;
        assert(sync_routes(&requested, &journal) == 3 && journal.n == 1 && removed == before);
        fake.rows[0] = good;
    }
    struct entry shadow = route(a.key.dst + 1, 32, g);
    shadow.ifa = physical_ip;
    push(&fake, shadow);
    assert(sync_routes(&requested, &journal) == 3 && journal.n == 1 && removed == before);
    assert(!sync_routes(&empty, &journal) && fake.n == 2 && !journal.n);
    assert(lookup(&fake, shadow.key) && lookup(&fake, foreign.key));
    /* Simulate the deployment-scale dataset without a PF_ROUTE write. */
    assert(!sync_routes(&empty, &journal));
    fake.n = requested.n = 0;
    for (int i = 0; i < 4303; i++)
        push(&requested, route(0x65200000u + 256u * i, 24, g));
    assert(sync_routes(&requested, &journal) == 0 && fake.n == 4303);
    assert(sync_routes(&requested, &journal) == 0 && fake.n == 4303);
    physical_ip++;
    assert(!sync_routes(&requested, &journal) && fake.n == 4303);
    for (size_t i = 0; i < fake.n; i++) assert(fake.rows[i].ifa == physical_ip);
    fprintf(stderr, "[expected test injection] delete cannot locate a still-present route\n");
    stale_delete = true;
    assert(sync_routes(&empty, &journal) != 0 && fake.n == 4303 && journal.n == 4303);
    stale_delete = false;
    assert(sync_routes(&empty, &journal) == 0 && fake.n == 0 && journal.n == 0);
    puts("msroute synthetic tests passed");
}
