#define MS_TEST
#include "msroute.c"
#include <assert.h>

/* Only a synthetic routing table is writable in this build. */
static int fail_after = -1;
static bool stale_delete;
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
        push(&fake, *e);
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
    static struct table requested, empty;
    push(&requested, a);
    push(&requested, b);
    assert(sync_routes(&requested, &journal) == 0 && added == 2 && removed == 0);
    unsigned n = saved;
    assert(sync_routes(&requested, &journal) == 0 && added == 2 && removed == 0 && saved == n);
    requested.rows[0].gw = h;
    requested.rows[1].gw = h;
    assert(sync_routes(&requested, &journal) == 0 && added == 4 && removed == 2);
    fake.rows[0].flags &= ~RTF_PROTO1;
    assert(!sync_routes(&empty, &journal) && fake.n == 1 && !journal.n);
    assert(!sync_routes(&requested, &journal) && fake.n == 2 && journal.n == 1);
    assert(!sync_routes(&empty, &journal) && fake.n == 1 && !journal.n);
    fprintf(stderr, "[expected test injection] second add will report ENETUNREACH\n");
    fake.n = 0;
    fail_after = 1;
    assert(sync_routes(&requested, &journal) != 0 && fake.n == 0 && journal.n == 0);
    /* A kill between a successful write and the next write leaves intents in the journal. */
    fail_after = -1;
    journal = requested;
    fake.n = 0;
    push(&fake, requested.rows[0]);
    assert(!sync_routes(&empty, &journal) && !fake.n && !journal.n);
    /* A matching tag without a journal must never be adopted. */
    push(&fake, a);
    assert(!sync_routes(&empty, &journal) && fake.n == 1);
    assert(!sync_routes(&requested, &journal) && fake.n == 2 && journal.n == 1);
    /* Simulate the deployment-scale dataset without a PF_ROUTE write. */
    assert(!sync_routes(&empty, &journal));
    fake.n = requested.n = 0;
    for (int i = 0; i < 4303; i++)
        push(&requested, route(0x65200000u + 256u * i, 24, g));
    assert(sync_routes(&requested, &journal) == 0 && fake.n == 4303);
    assert(sync_routes(&requested, &journal) == 0 && fake.n == 4303);
    fprintf(stderr, "[expected test injection] delete cannot locate a still-present route\n");
    stale_delete = true;
    assert(sync_routes(&empty, &journal) != 0 && fake.n == 4303 && journal.n == 4303);
    stale_delete = false;
    assert(sync_routes(&empty, &journal) == 0 && fake.n == 0 && journal.n == 0);
    puts("msroute synthetic tests passed");
}
