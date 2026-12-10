/*
 * Unit tests for lib/gigaflow-offload.c (no hardware, no DPDK).
 */

#include <config.h>
#undef NDEBUG
#include <stdio.h>
#include <string.h>

#include "gigaflow-offload.h"
#include "netlink.h"
#include "odp-netlink.h"
#include "odp-util.h"
#include "openvswitch/match.h"
#include "openvswitch/ofpbuf.h"
#include "ovstest.h"
#include "packets.h"
#include "util.h"

#define CHECK(COND)                                                     \
    do {                                                                \
        if (!(COND)) {                                                  \
            fprintf(stderr, "%s:%d: check failed: %s\n",                \
                    __FILE__, __LINE__, #COND);                         \
            exit(1);                                                    \
        }                                                               \
    } while (0)

#define CHECK_REJECT(GOT, WANT)                                         \
    do {                                                                \
        enum gf_hw_reject got_ = (GOT);                                 \
        if (got_ != (WANT)) {                                           \
            fprintf(stderr, "%s:%d: got '%s', want '%s'\n",             \
                    __FILE__, __LINE__, gf_hw_reject_to_string(got_),   \
                    gf_hw_reject_to_string(WANT));                      \
            exit(1);                                                    \
        }                                                               \
    } while (0)

#define N_STAGES 4

/* The builder accepted the entry as a punt for 'want': it keeps its
 * position, has no actions, and jumps to the fallback group. */
static void
check_punt(int line, enum gf_hw_reject got, const struct gf_hw_entry *e,
           enum gf_hw_reject want)
{
    if (got != GF_HW_OK || e->kind != GF_HW_PUNT || e->punt_reason != want
        || e->actions.size || e->has_rewrites
        || e->punt_group != gf_hw_fallback_group(N_STAGES)
        || e->group < gf_hw_stage_group(0)
        || e->group >= gf_hw_fallback_group(N_STAGES)
        || e->match.wc.masks.nw_tos) {
        fprintf(stderr, "%s:%d: want a punt for '%s', got '%s' kind %d "
                "reason '%s'\n", __FILE__, line,
                gf_hw_reject_to_string(want), gf_hw_reject_to_string(got),
                (int) e->kind, gf_hw_reject_to_string(e->punt_reason));
        exit(1);
    }
}
#define CHECK_PUNT(GOT, E, WANT) check_punt(__LINE__, (GOT), (E), (WANT))

/* --- Helpers that build what the mapper produces. ---------------------- */

/* An entry match as dp_netdev_flow_add_gigaflow() hands it to the offload
 * layer: in_port, some header fields, and the start tag as an exact TOS
 * match. */
static void
make_match(struct match *m, ovs_be16 dl_type, uint8_t start_tag,
           uint32_t stage, uint32_t gf_priority)
{
    match_init_catchall(m);
    match_set_in_port(m, u32_to_odp(1));
    match_set_dl_type(m, dl_type);
    if (dl_type == htons(ETH_TYPE_IP)) {
        match_set_nw_dst(m, htonl(0x0a000002));
    }
    m->flow.nw_tos = start_tag;
    m->wc.masks.nw_tos = 0xff;
    m->table_id = stage;
    m->gf_priority = gf_priority;
}

static void
put_ipv4(struct ofpbuf *a, ovs_be32 dst, bool set_dst, uint8_t tos,
         uint8_t tos_mask)
{
    struct ovs_key_ipv4 key, mask;
    size_t ofs = nl_msg_start_nested(a, OVS_ACTION_ATTR_SET_MASKED);
    uint8_t *buf = nl_msg_put_unspec_uninit(a, OVS_KEY_ATTR_IPV4,
                                            2 * sizeof key);

    memset(&key, 0, sizeof key);
    memset(&mask, 0, sizeof mask);
    if (set_dst) {
        key.ipv4_dst = dst;
        mask.ipv4_dst = OVS_BE32_MAX;
    }
    key.ipv4_tos = tos;
    mask.ipv4_tos = tos_mask;
    memcpy(buf, &key, sizeof key);
    memcpy(buf + sizeof key, &mask, sizeof mask);
    nl_msg_end_nested(a, ofs);
}

/* The tag write the mapper emits: set(ipv4(tos=tag)). */
static void
put_tag(struct ofpbuf *a, uint8_t tag)
{
    put_ipv4(a, 0, false, tag, 0xff);
}

static void
put_eth_src(struct ofpbuf *a)
{
    struct ovs_key_ethernet key, mask;
    size_t ofs = nl_msg_start_nested(a, OVS_ACTION_ATTR_SET_MASKED);
    uint8_t *buf = nl_msg_put_unspec_uninit(a, OVS_KEY_ATTR_ETHERNET,
                                            2 * sizeof key);

    memset(&key, 0, sizeof key);
    memset(&mask, 0, sizeof mask);
    key.eth_src = (struct eth_addr) { { { 0, 0, 0, 0, 0, 9 } } };
    mask.eth_src = eth_addr_exact;
    memcpy(buf, &key, sizeof key);
    memcpy(buf + sizeof key, &mask, sizeof mask);
    nl_msg_end_nested(a, ofs);
}

static void
put_output(struct ofpbuf *a, uint32_t port)
{
    nl_msg_put_odp_port(a, OVS_ACTION_ATTR_OUTPUT, u32_to_odp(port));
}

static enum gf_hw_reject
build_n(const struct match *m, const struct ofpbuf *a, uint8_t next_tag,
        uint8_t n_stages, struct gf_hw_entry *e)
{
    struct gf_offload_info gf = {
        .is_gigaflow = true,
        .next_tag = next_tag,
        .n_stages = n_stages,
    };

    return gf_hw_build_entry(m, a->data, a->size, &gf, e);
}

static enum gf_hw_reject
build(const struct match *m, const struct ofpbuf *a, uint8_t next_tag,
      struct gf_hw_entry *e)
{
    return build_n(m, a, next_tag, N_STAGES, e);
}

/* Returns the masked set(ipv4) in 'actions', or NULL. */
static const struct nlattr *
find_set_ipv4(const struct ofpbuf *actions)
{
    const struct nlattr *nla;
    size_t left;

    NL_ATTR_FOR_EACH (nla, left, actions->data, actions->size) {
        if (nl_attr_type(nla) == OVS_ACTION_ATTR_SET_MASKED
            && nl_attr_type(nl_attr_get(nla)) == OVS_KEY_ATTR_IPV4) {
            return nl_attr_get(nla);
        }
    }
    return NULL;
}

static size_t
count_actions(const struct ofpbuf *actions)
{
    const struct nlattr *nla;
    size_t left, n = 0;

    NL_ATTR_FOR_EACH (nla, left, actions->data, actions->size) {
        n++;
    }
    return n;
}

/* --- Tests. ------------------------------------------------------------ */

static void
test_priorities(void)
{
    /* Software tries gf_priority 63 first: it must win in hardware. */
    CHECK(gf_hw_entry_priority(63) == 1);
    CHECK(gf_hw_entry_priority(0) == 64);
    CHECK(gf_hw_entry_priority(0) < GF_HW_PRIO_DEFAULT);
    CHECK(gf_hw_stage_group(0) == 2);
    CHECK(gf_hw_fallback_group(N_STAGES) == 2 + N_STAGES);
    printf("priorities: ok\n");
}

static void
test_continue(void)
{
    struct gf_hw_entry e;
    struct ofpbuf a;
    struct match m;

    /* Stage 1 entry for OpenFlow tables 3..4: matches tag 3, sets tag 5. */
    make_match(&m, htons(ETH_TYPE_IP), 3, 1, 2);
    ofpbuf_init(&a, 0);
    put_tag(&a, 5);
    CHECK_REJECT(build(&m, &a, 5, &e), GF_HW_OK);
    CHECK(e.kind == GF_HW_CONTINUE);
    CHECK(e.group == gf_hw_stage_group(1));
    CHECK(e.priority == gf_hw_entry_priority(2));
    CHECK(e.start_tag == 3 && e.next_tag == 5);
    CHECK(e.next_group == gf_hw_stage_group(2));
    /* The tag left the match; the real headers stay. */
    CHECK(e.match.wc.masks.nw_tos == 0 && e.match.flow.nw_tos == 0);
    CHECK(e.match.flow.nw_dst == htonl(0x0a000002));
    CHECK(e.match.wc.masks.nw_dst == OVS_BE32_MAX);
    CHECK(e.actions.size == 0);
    gf_hw_entry_uninit(&e);
    ofpbuf_uninit(&a);

    /* A continuation from the last stage goes to the fallback group. */
    make_match(&m, htons(ETH_TYPE_IP), 0, N_STAGES - 1, 0);
    ofpbuf_init(&a, 0);
    put_tag(&a, 7);
    CHECK_REJECT(build(&m, &a, 7, &e), GF_HW_OK);
    CHECK(e.next_group == gf_hw_fallback_group(N_STAGES));
    gf_hw_entry_uninit(&e);
    ofpbuf_uninit(&a);

    /* Next tag == start tag: the mapper's commit only writes TOS when it
     * differs from 0, so here it writes it (5 != 0) ... */
    make_match(&m, htons(ETH_TYPE_IP), 5, 2, 0);
    ofpbuf_init(&a, 0);
    put_tag(&a, 5);
    CHECK_REJECT(build(&m, &a, 5, &e), GF_HW_OK);
    gf_hw_entry_uninit(&e);
    ofpbuf_uninit(&a);

    /* ... and for a continuation to table 0 it writes nothing, so software
     * keeps the start tag: not what the offload info says.  Refuse. */
    make_match(&m, htons(ETH_TYPE_IP), 4, 2, 0);
    ofpbuf_init(&a, 0);
    CHECK_PUNT(build(&m, &a, 0, &e), &e, GF_HW_REJECT_TAG_MISMATCH);
    gf_hw_entry_uninit(&e);
    /* Start tag 0, next tag 0, no write: consistent. */
    make_match(&m, htons(ETH_TYPE_IP), 0, 2, 0);
    CHECK_REJECT(build(&m, &a, 0, &e), GF_HW_OK);
    CHECK(e.next_tag == 0);
    gf_hw_entry_uninit(&e);
    ofpbuf_uninit(&a);
    printf("continue: ok\n");
}

static void
test_continue_rewrites(void)
{
    const struct nlattr *set;
    struct ovs_key_ipv4 k, mk;
    struct gf_hw_entry e;
    struct ofpbuf a;
    struct match m;

    make_match(&m, htons(ETH_TYPE_IP), 0, 0, 1);

    /* A header rewrite in the same set(ipv4) as the tag: the rewrite stays,
     * the TOS bits become the next tag. */
    ofpbuf_init(&a, 0);
    put_ipv4(&a, htonl(0x0a000009), true, 2, 0xff);
    CHECK_REJECT(build(&m, &a, 2, &e), GF_HW_OK);
    CHECK(e.kind == GF_HW_CONTINUE && e.has_rewrites);
    CHECK(e.next_tag == 2 && e.next_group == gf_hw_stage_group(1));
    CHECK(count_actions(&e.actions) == 1);
    set = find_set_ipv4(&e.actions);
    CHECK(set && nl_attr_get_size(set) == 2 * sizeof k);
    memcpy(&k, nl_attr_get(set), sizeof k);
    memcpy(&mk, (const uint8_t *) nl_attr_get(set) + sizeof k, sizeof mk);
    CHECK(k.ipv4_dst == htonl(0x0a000009) && mk.ipv4_dst == OVS_BE32_MAX);
    CHECK(k.ipv4_tos == 0 && mk.ipv4_tos == 0);
    gf_hw_entry_uninit(&e);
    ofpbuf_uninit(&a);

    /* A rewrite of another layer is kept as is. */
    ofpbuf_init(&a, 0);
    put_eth_src(&a);
    put_tag(&a, 2);
    CHECK_REJECT(build(&m, &a, 2, &e), GF_HW_OK);
    CHECK(e.kind == GF_HW_CONTINUE && e.has_rewrites);
    CHECK(count_actions(&e.actions) == 1 && !find_set_ipv4(&e.actions));
    gf_hw_entry_uninit(&e);
    ofpbuf_uninit(&a);
    printf("continue rewrites: ok\n");
}

static void
test_continue_punts(void)
{
    struct gf_hw_entry e;
    struct ofpbuf a;
    struct match m;

    make_match(&m, htons(ETH_TYPE_IP), 0, 0, 1);

    /* Output before the chain is complete. */
    ofpbuf_init(&a, 0);
    put_tag(&a, 2);
    put_output(&a, 3);
    CHECK_PUNT(build(&m, &a, 2, &e), &e, GF_HW_REJECT_NONTERMINAL_OUTPUT);
    gf_hw_entry_uninit(&e);
    ofpbuf_uninit(&a);

    /* Tag written is not the next tag. */
    ofpbuf_init(&a, 0);
    put_tag(&a, 3);
    CHECK_PUNT(build(&m, &a, 2, &e), &e, GF_HW_REJECT_TAG_MISMATCH);
    gf_hw_entry_uninit(&e);
    ofpbuf_uninit(&a);
    printf("continue punts: ok\n");
}

static void
test_output_terminal(void)
{
    const struct nlattr *set;
    struct ovs_key_ipv4 k, mk;
    struct gf_hw_entry e;
    struct ofpbuf a;
    struct match m;

    /* Tag only, then output: the provider gets just the output. */
    make_match(&m, htons(ETH_TYPE_IP), 2, 1, 4);
    ofpbuf_init(&a, 0);
    put_tag(&a, GF_TAG_OUTPUT);
    put_output(&a, 2);
    CHECK_REJECT(build(&m, &a, GF_TAG_OUTPUT, &e), GF_HW_OK);
    CHECK(e.kind == GF_HW_OUTPUT && !e.has_rewrites);
    CHECK(count_actions(&e.actions) == 1);
    CHECK(!find_set_ipv4(&e.actions));
    gf_hw_entry_uninit(&e);
    ofpbuf_uninit(&a);

    /* A rewrite in the same set(ipv4) as the tag: keep the rewrite, drop
     * the TOS bits (hardware never writes the packet's TOS). */
    ofpbuf_init(&a, 0);
    put_ipv4(&a, htonl(0x0a000009), true, GF_TAG_OUTPUT, 0xff);
    put_output(&a, 2);
    CHECK_REJECT(build(&m, &a, GF_TAG_OUTPUT, &e), GF_HW_OK);
    CHECK(e.kind == GF_HW_OUTPUT && e.has_rewrites);
    CHECK(count_actions(&e.actions) == 2);
    set = find_set_ipv4(&e.actions);
    CHECK(set && nl_attr_get_size(set) == 2 * sizeof k);
    memcpy(&k, nl_attr_get(set), sizeof k);
    memcpy(&mk, (const uint8_t *) nl_attr_get(set) + sizeof k, sizeof mk);
    CHECK(k.ipv4_dst == htonl(0x0a000009) && mk.ipv4_dst == OVS_BE32_MAX);
    CHECK(k.ipv4_tos == 0 && mk.ipv4_tos == 0);
    gf_hw_entry_uninit(&e);
    ofpbuf_uninit(&a);

    /* A rewrite of another layer is kept as is. */
    ofpbuf_init(&a, 0);
    put_eth_src(&a);
    put_tag(&a, GF_TAG_OUTPUT);
    put_output(&a, 2);
    CHECK_REJECT(build(&m, &a, GF_TAG_OUTPUT, &e), GF_HW_OK);
    CHECK(e.has_rewrites && count_actions(&e.actions) == 2);
    gf_hw_entry_uninit(&e);
    ofpbuf_uninit(&a);

    /* A masked set whose mask is all zeros changes nothing: dropped. */
    ofpbuf_init(&a, 0);
    {
        struct ovs_key_ethernet key, mask;
        size_t ofs = nl_msg_start_nested(&a, OVS_ACTION_ATTR_SET_MASKED);
        uint8_t *buf = nl_msg_put_unspec_uninit(&a, OVS_KEY_ATTR_ETHERNET,
                                                2 * sizeof key);

        memset(&key, 0, sizeof key);
        memset(&mask, 0, sizeof mask);
        key.eth_src = (struct eth_addr) { { { 0, 0, 0, 0, 0, 9 } } };
        memcpy(buf, &key, sizeof key);
        memcpy(buf + sizeof key, &mask, sizeof mask);
        nl_msg_end_nested(&a, ofs);
    }
    put_tag(&a, GF_TAG_OUTPUT);
    put_output(&a, 2);
    CHECK_REJECT(build(&m, &a, GF_TAG_OUTPUT, &e), GF_HW_OK);
    CHECK(!e.has_rewrites && count_actions(&e.actions) == 1);
    gf_hw_entry_uninit(&e);
    ofpbuf_uninit(&a);

    /* Exactly one output. */
    ofpbuf_init(&a, 0);
    put_tag(&a, GF_TAG_OUTPUT);
    CHECK_PUNT(build(&m, &a, GF_TAG_OUTPUT, &e), &e,
               GF_HW_REJECT_OUTPUT_COUNT);
    gf_hw_entry_uninit(&e);
    put_output(&a, 2);
    put_output(&a, 3);
    CHECK_PUNT(build(&m, &a, GF_TAG_OUTPUT, &e), &e,
               GF_HW_REJECT_OUTPUT_COUNT);
    gf_hw_entry_uninit(&e);
    ofpbuf_uninit(&a);
    printf("output terminal: ok\n");
}

static void
test_drop_terminal(void)
{
    struct gf_hw_entry e;
    struct ofpbuf a;
    struct match m;

    /* What the mapper emits for a traversal that drops: no tag write (the
     * final flow is empty) and OUTPUT(0).  The offload info says DROP. */
    make_match(&m, htons(ETH_TYPE_IP), 3, 1, 3);
    ofpbuf_init(&a, 0);
    put_output(&a, 0);
    CHECK_REJECT(build(&m, &a, GF_TAG_DROP, &e), GF_HW_OK);
    CHECK(e.kind == GF_HW_DROP);
    CHECK(e.group == gf_hw_stage_group(1));
    CHECK(e.priority == gf_hw_entry_priority(3));
    CHECK(e.start_tag == 3);
    CHECK(e.match.wc.masks.nw_tos == 0);
    CHECK(e.actions.size == 0 && !e.has_rewrites);
    gf_hw_entry_uninit(&e);
    ofpbuf_uninit(&a);

    /* With a tag write and rewrites: still a drop, actions unused. */
    ofpbuf_init(&a, 0);
    put_eth_src(&a);
    put_ipv4(&a, htonl(0x0a000009), true, GF_TAG_DROP, 0xff);
    put_output(&a, 0);
    CHECK_REJECT(build(&m, &a, GF_TAG_DROP, &e), GF_HW_OK);
    CHECK(e.kind == GF_HW_DROP && e.actions.size == 0);
    gf_hw_entry_uninit(&e);
    ofpbuf_uninit(&a);

    /* No actions at all. */
    ofpbuf_init(&a, 0);
    CHECK_REJECT(build(&m, &a, GF_TAG_DROP, &e), GF_HW_OK);
    CHECK(e.kind == GF_HW_DROP);
    gf_hw_entry_uninit(&e);
    ofpbuf_uninit(&a);

    /* The entry checks still apply. */
    make_match(&m, htons(ETH_TYPE_ARP), 0, 0, 0);
    ofpbuf_init(&a, 0);
    CHECK_REJECT(build(&m, &a, GF_TAG_DROP, &e), GF_HW_REJECT_NOT_IPV4);
    gf_hw_entry_uninit(&e);
    ofpbuf_uninit(&a);
    printf("drop terminal: ok\n");
}

static void
test_rejects(void)
{
    struct gf_offload_info gf = { .is_gigaflow = false };
    struct gf_hw_entry e;
    struct ofpbuf a;
    struct match m;

    ofpbuf_init(&a, 0);
    put_tag(&a, 2);

    make_match(&m, htons(ETH_TYPE_IP), 0, 0, 0);
    CHECK_REJECT(gf_hw_build_entry(&m, a.data, a.size, &gf, &e),
                 GF_HW_REJECT_NOT_GIGAFLOW);
    gf_hw_entry_uninit(&e);

    make_match(&m, htons(ETH_TYPE_IP), 0, N_STAGES, 0);
    CHECK_REJECT(build(&m, &a, 2, &e), GF_HW_REJECT_BAD_STAGE);
    gf_hw_entry_uninit(&e);
    make_match(&m, htons(ETH_TYPE_IP), 0, 0, 0);
    CHECK_REJECT(build_n(&m, &a, 2, GIGAFLOW_TABLES_LIMIT + 1, &e),
                 GF_HW_REJECT_BAD_STAGE);
    gf_hw_entry_uninit(&e);

    make_match(&m, htons(ETH_TYPE_IP), 0, 0, GIGAFLOW_PRIORITIES_LIMIT);
    CHECK_REJECT(build(&m, &a, 2, &e), GF_HW_REJECT_BAD_PRIORITY);
    gf_hw_entry_uninit(&e);

    /* The start tag must be an exact TOS match below the terminal tags. */
    make_match(&m, htons(ETH_TYPE_IP), 0, 0, 0);
    m.wc.masks.nw_tos = 0xfc;
    CHECK_REJECT(build(&m, &a, 2, &e), GF_HW_REJECT_BAD_START_TAG);
    gf_hw_entry_uninit(&e);
    make_match(&m, htons(ETH_TYPE_IP), GF_TAG_DROP, 0, 0);
    CHECK_REJECT(build(&m, &a, 2, &e), GF_HW_REJECT_BAD_START_TAG);
    gf_hw_entry_uninit(&e);

    /* Non-IPv4 never enters the hardware pipeline. */
    make_match(&m, htons(ETH_TYPE_ARP), 0, 0, 0);
    CHECK_REJECT(build(&m, &a, 2, &e), GF_HW_REJECT_NOT_IPV4);
    gf_hw_entry_uninit(&e);
    /* An entry that does not match dl_type is fine: the root rule only
     * admits IPv4. */
    make_match(&m, htons(ETH_TYPE_IP), 0, 0, 0);
    m.wc.masks.dl_type = 0;
    m.wc.masks.nw_dst = 0;
    CHECK_REJECT(build(&m, &a, 2, &e), GF_HW_OK);
    gf_hw_entry_uninit(&e);
    ofpbuf_uninit(&a);

    /* A real DSCP/ECN rewrite (partial TOS mask). */
    make_match(&m, htons(ETH_TYPE_IP), 0, 0, 0);
    ofpbuf_init(&a, 0);
    put_ipv4(&a, 0, false, 0x28, 0xfc);
    put_output(&a, 2);
    CHECK_PUNT(build(&m, &a, GF_TAG_OUTPUT, &e), &e,
               GF_HW_REJECT_UNSUPPORTED_ACTION);
    gf_hw_entry_uninit(&e);
    ofpbuf_uninit(&a);

    /* An unmasked set(ipv4) would write TOS with other fields. */
    ofpbuf_init(&a, 0);
    {
        struct ovs_key_ipv4 key;

        memset(&key, 0, sizeof key);
        key.ipv4_tos = GF_TAG_OUTPUT;
        size_t ofs = nl_msg_start_nested(&a, OVS_ACTION_ATTR_SET);

        nl_msg_put_unspec(&a, OVS_KEY_ATTR_IPV4, &key, sizeof key);
        nl_msg_end_nested(&a, ofs);
    }
    put_output(&a, 2);
    CHECK_PUNT(build(&m, &a, GF_TAG_OUTPUT, &e), &e,
               GF_HW_REJECT_UNSUPPORTED_ACTION);
    gf_hw_entry_uninit(&e);
    ofpbuf_uninit(&a);

    /* Anything but rewrites and output. */
    ofpbuf_init(&a, 0);
    put_tag(&a, GF_TAG_OUTPUT);
    nl_msg_put_u32(&a, OVS_ACTION_ATTR_RECIRC, 1);
    put_output(&a, 2);
    CHECK_PUNT(build(&m, &a, GF_TAG_OUTPUT, &e), &e,
               GF_HW_REJECT_UNSUPPORTED_ACTION);
    gf_hw_entry_uninit(&e);
    ofpbuf_uninit(&a);

    /* Truncated action list. */
    ofpbuf_init(&a, 0);
    put_tag(&a, GF_TAG_OUTPUT);
    put_output(&a, 2);
    CHECK_PUNT(gf_hw_build_entry(&m, a.data, a.size - 2,
                                   &(struct gf_offload_info) {
                                       .is_gigaflow = true,
                                       .next_tag = GF_TAG_OUTPUT,
                                       .n_stages = N_STAGES },
                                   &e), &e,
               GF_HW_REJECT_MALFORMED_ACTION);
    gf_hw_entry_uninit(&e);
    ofpbuf_uninit(&a);
    /* A provider that cannot express an accepted entry punts it: the
     * position stays, the actions go. */
    make_match(&m, htons(ETH_TYPE_IP), 3, 2, 7);
    ofpbuf_init(&a, 0);
    put_eth_src(&a);
    put_tag(&a, GF_TAG_OUTPUT);
    put_output(&a, 2);
    CHECK_REJECT(build(&m, &a, GF_TAG_OUTPUT, &e), GF_HW_OK);
    CHECK(e.kind == GF_HW_OUTPUT && e.has_rewrites);
    gf_hw_entry_make_punt(&e, GF_HW_REJECT_HW_INSTALL);
    CHECK_PUNT(GF_HW_OK, &e, GF_HW_REJECT_HW_INSTALL);
    CHECK(e.group == gf_hw_stage_group(2));
    CHECK(e.priority == gf_hw_entry_priority(7));
    CHECK(e.start_tag == 3);
    gf_hw_entry_uninit(&e);
    ofpbuf_uninit(&a);
    printf("rejects and punts: ok\n");
}

static void
test_layout(void)
{
    struct gf_hw_infra_rule rules[GF_HW_MAX_INFRA_RULES];
    size_t n = gf_hw_infra_rules(N_STAGES, rules);

    CHECK(n == 2 + N_STAGES);
    CHECK(rules[0].kind == GF_HW_INFRA_ROOT
          && rules[0].group == GF_HW_GROUP_ROOT
          && rules[0].jump_group == GF_HW_GROUP_INIT);
    CHECK(rules[1].kind == GF_HW_INFRA_INIT
          && rules[1].group == GF_HW_GROUP_INIT
          && rules[1].jump_group == gf_hw_stage_group(0));
    for (uint32_t k = 0; k < N_STAGES; k++) {
        const struct gf_hw_infra_rule *r = &rules[2 + k];

        CHECK(r->kind == GF_HW_INFRA_STAGE_DEFAULT);
        CHECK(r->group == gf_hw_stage_group(k));
        CHECK(r->jump_group == gf_hw_stage_group(k) + 1);
        CHECK(r->priority == GF_HW_PRIO_DEFAULT);
    }
    CHECK(rules[n - 1].jump_group == gf_hw_fallback_group(N_STAGES));

    CHECK(gf_hw_infra_rules(0, rules) == 0);
    CHECK(gf_hw_infra_rules(GIGAFLOW_TABLES_LIMIT, rules)
          == GF_HW_MAX_INFRA_RULES);
    CHECK(gf_hw_infra_rules(GIGAFLOW_TABLES_LIMIT + 1, rules) == 0);
    printf("layout: ok\n");
}

/* --- Rule set vs software lookup. ------------------------------------------
 *
 * A model of software lookup (gigaflow_lookup_batch()) and a model of the
 * hardware groups run the same entries on the same packets.  The hardware
 * model takes the rules from gf_hw_infra_rules() and gf_hw_build_entry().
 *
 * Each run gives a verdict and the packet as it leaves: the output packet
 * for an OUTPUT, or the packet handed to the rest of software on a miss. */

struct gf_spec {
    uint32_t stage, gf_priority;
    uint8_t start_tag, next_tag;
    ovs_be32 nw_src;              /* 0: wildcard */
    ovs_be16 tp_dst;              /* 0: wildcard */
    uint32_t port;                /* OUTPUT entries */
    ovs_be16 set_tp_dst;          /* 0: no rewrite; else rewrite tp_dst */
    bool punt;                    /* Hardware cannot express the actions:
                                   * the mapper's actions get a RECIRC. */
};

#define SIM_MISS UINT32_MAX       /* packet goes to software */
#define SIM_DROPPED (UINT32_MAX - 1)

struct sim_res {
    uint32_t verdict;             /* Output port, SIM_MISS or SIM_DROPPED. */
    struct flow pkt;
};

static void
spec_match(const struct gf_spec *sp, struct match *m)
{
    match_init_catchall(m);
    match_set_dl_type(m, htons(ETH_TYPE_IP));
    if (sp->nw_src) {
        match_set_nw_src(m, sp->nw_src);
    }
    if (sp->tp_dst) {
        match_set_nw_proto(m, IPPROTO_TCP);
        match_set_tp_dst(m, sp->tp_dst);
    }
    m->flow.nw_tos = sp->start_tag;
    m->wc.masks.nw_tos = 0xff;
    m->table_id = sp->stage;
    m->gf_priority = sp->gf_priority;
}

static bool
sim_flow_matches(const struct match *m, const struct flow *f)
{
    const uint8_t *fp = (const uint8_t *) f;
    const uint8_t *mp = (const uint8_t *) &m->flow;
    const uint8_t *wp = (const uint8_t *) &m->wc.masks;

    for (size_t i = 0; i < sizeof *f; i++) {
        if ((fp[i] ^ mp[i]) & wp[i]) {
            return false;
        }
    }
    return true;
}

/* Same verdict and, unless dropped, the same packet.  TOS is left out:
 * software keeps the tag there, hardware never writes it (checked
 * separately). */
static bool
sim_res_equal(const struct sim_res *a, const struct sim_res *b)
{
    struct flow fa = a->pkt, fb = b->pkt;

    if (a->verdict != b->verdict) {
        return false;
    }
    if (a->verdict == SIM_DROPPED) {
        return true;
    }
    fa.nw_tos = fb.nw_tos = 0;
    return !memcmp(&fa, &fb, sizeof fa);
}

/* Software: stages in order on a copy of the packet, the tag is the copy's
 * TOS byte, and each hit's actions run on the copy before the next stage.
 * On a miss the copy is dropped and the original packet goes on to the
 * Megaflow cache.
 *
 * A chain ending in a drop is modelled by its end result.  The mapper writes
 * no tag 254 for it, so real software misses Gigaflow, and the Megaflow
 * entry from the same upcall drops the packet. */
static struct sim_res
sw_run(const struct gf_spec *specs, size_t n, const struct flow *pkt)
{
    struct sim_res res = { .verdict = SIM_MISS, .pkt = *pkt };
    struct flow f = *pkt;

    for (uint32_t k = 0; k < N_STAGES; k++) {
        const struct gf_spec *best = NULL;

        for (size_t i = 0; i < n; i++) {
            struct match m;

            spec_match(&specs[i], &m);
            if (specs[i].stage == k && sim_flow_matches(&m, &f)
                && (!best || specs[i].gf_priority > best->gf_priority)) {
                best = &specs[i];
            }
        }
        if (best) {
            if (best->next_tag == GF_TAG_DROP) {
                res.verdict = SIM_DROPPED;
                return res;
            }
            if (best->set_tp_dst) {
                f.tp_dst = best->set_tp_dst;
            }
            if (best->next_tag == GF_TAG_OUTPUT) {
                res.verdict = best->port;
                res.pkt = f;
                return res;
            }
            f.nw_tos = best->next_tag;
        }
    }
    return res;
}

enum sim_act { SIM_JUMP, SIM_SET_TAG_JUMP, SIM_OUTPUT, SIM_DROP };

struct sim_rule {
    uint32_t group, priority;
    bool match_tag;
    uint8_t tag;
    bool root;                    /* matches IPv4 with TOS 0 only */
    struct match match;           /* catch-all for default rules */
    ovs_be16 set_tp_dst;          /* 0: no rewrite */
    enum sim_act act;
    uint8_t set_tag;
    uint32_t jump_group;
    uint32_t out_port;
};

/* Hardware: groups, priorities (lower wins), a TAG register whose value on
 * arrival is 'arrival_reg'.  Rewrites apply to the packet itself, so a
 * packet that misses after a rewrite reaches software rewritten.  The
 * packet's TOS is never written. */
static struct sim_res
hw_run(const struct sim_rule *rules, size_t n, const struct flow *pkt,
       uint32_t arrival_reg)
{
    uint32_t group = GF_HW_GROUP_ROOT, reg = arrival_reg;
    struct sim_res res = { .verdict = SIM_MISS, .pkt = *pkt };
    struct flow *f = &res.pkt;

    for (int hops = 0; hops < 64; hops++) {
        const struct sim_rule *best = NULL;

        for (size_t i = 0; i < n; i++) {
            const struct sim_rule *r = &rules[i];

            if (r->group == group
                && (!r->match_tag || (reg & 0xff) == r->tag)
                && (!r->root || (f->dl_type == htons(ETH_TYPE_IP)
                                 && f->nw_tos == 0))
                && sim_flow_matches(&r->match, f)
                && (!best || r->priority < best->priority)) {
                best = r;
            }
        }
        if (!best) {
            return res;
        }
        if (best->set_tp_dst) {
            f->tp_dst = best->set_tp_dst;
        }
        switch (best->act) {
        case SIM_SET_TAG_JUMP:
            reg = (reg & ~0xffu) | best->set_tag;
            /* fall through */
        case SIM_JUMP:
            group = best->jump_group;
            break;
        case SIM_OUTPUT:
            res.verdict = best->out_port;
            return res;
        case SIM_DROP:
            res.verdict = SIM_DROPPED;
            return res;
        }
    }
    return res;
}

static void
put_tcp_dst(struct ofpbuf *a, ovs_be16 dst)
{
    struct ovs_key_tcp key, mask;
    size_t ofs = nl_msg_start_nested(a, OVS_ACTION_ATTR_SET_MASKED);
    uint8_t *buf = nl_msg_put_unspec_uninit(a, OVS_KEY_ATTR_TCP,
                                            2 * sizeof key);

    memset(&key, 0, sizeof key);
    memset(&mask, 0, sizeof mask);
    key.tcp_dst = dst;
    mask.tcp_dst = OVS_BE16_MAX;
    memcpy(buf, &key, sizeof key);
    memcpy(buf + sizeof key, &mask, sizeof mask);
    nl_msg_end_nested(a, ofs);
}

/* Returns the tp_dst that the built entry's actions write, or 0. */
static ovs_be16
built_tcp_dst(const struct ofpbuf *actions)
{
    const struct nlattr *nla;
    size_t left;

    NL_ATTR_FOR_EACH (nla, left, actions->data, actions->size) {
        if (nl_attr_type(nla) == OVS_ACTION_ATTR_SET_MASKED
            && nl_attr_type(nl_attr_get(nla)) == OVS_KEY_ATTR_TCP) {
            struct ovs_key_tcp key;

            memcpy(&key, nl_attr_get(nl_attr_get(nla)), sizeof key);
            return key.tcp_dst;
        }
    }
    return 0;
}

/* Builds the hardware rule set for 'specs'.  If 'no_init', the root rule
 * jumps straight to stage 0, so stage 0 reads TAG as it arrived. */
static size_t
hw_build(struct sim_rule *rules, const struct gf_spec *specs, size_t n_specs,
         bool no_init)
{
    struct gf_hw_infra_rule infra[GF_HW_MAX_INFRA_RULES];
    size_t n_infra = gf_hw_infra_rules(N_STAGES, infra);
    size_t n = 0;

    for (size_t i = 0; i < n_infra; i++) {
        struct sim_rule *r = &rules[n++];

        memset(r, 0, sizeof *r);
        r->group = infra[i].group;
        r->priority = infra[i].priority;
        match_init_catchall(&r->match);
        r->jump_group = infra[i].jump_group;
        switch (infra[i].kind) {
        case GF_HW_INFRA_ROOT:
            r->root = true;
            r->act = SIM_JUMP;
            if (no_init) {
                r->jump_group = gf_hw_stage_group(0);
            }
            break;
        case GF_HW_INFRA_INIT:
            r->act = SIM_SET_TAG_JUMP;
            r->set_tag = GF_HW_TAG_INIT;
            break;
        case GF_HW_INFRA_STAGE_DEFAULT:
            r->act = SIM_JUMP;
            break;
        }
    }
    for (size_t i = 0; i < n_specs; i++) {
        const struct gf_spec *sp = &specs[i];
        struct sim_rule *r = &rules[n++];
        struct gf_hw_entry e;
        struct ofpbuf a;
        struct match m;

        /* The actions the mapper composes for this entry.  For a drop it
         * writes no tag and outputs to port 0 (see gf_hw_build_entry()). */
        spec_match(sp, &m);
        ofpbuf_init(&a, 0);
        if (sp->next_tag == GF_TAG_DROP) {
            put_output(&a, 0);
        } else {
            if (sp->set_tp_dst) {
                put_tcp_dst(&a, sp->set_tp_dst);
            }
            put_tag(&a, sp->next_tag);
            if (sp->punt) {
                nl_msg_put_u32(&a, OVS_ACTION_ATTR_RECIRC, 1);
            }
            if (sp->next_tag == GF_TAG_OUTPUT) {
                put_output(&a, sp->port);
            }
        }
        CHECK_REJECT(build(&m, &a, sp->next_tag, &e), GF_HW_OK);
        CHECK(sp->punt == (e.kind == GF_HW_PUNT));
        ofpbuf_uninit(&a);

        memset(r, 0, sizeof *r);
        r->group = e.group;
        r->priority = e.priority;
        r->match_tag = true;
        r->tag = e.start_tag;
        r->match = e.match;
        /* The rewrite as the builder kept it. */
        r->set_tp_dst = built_tcp_dst(&e.actions);
        CHECK(e.has_rewrites == (r->set_tp_dst != 0));
        switch (e.kind) {
        case GF_HW_CONTINUE:
            r->act = SIM_SET_TAG_JUMP;
            r->set_tag = e.next_tag;
            r->jump_group = e.next_group;
            break;
        case GF_HW_OUTPUT:
            r->act = SIM_OUTPUT;
            r->out_port = sp->port;
            break;
        case GF_HW_DROP:
            r->act = SIM_DROP;
            break;
        case GF_HW_PUNT:
            /* The fallback group is empty: the packet goes to software. */
            r->act = SIM_JUMP;
            r->jump_group = e.punt_group;
            break;
        }
        gf_hw_entry_uninit(&e);
    }
    return n;
}

/* Hardware, then software for a packet that hardware hands to software. */
static struct sim_res
e2e_run(const struct sim_rule *rules, size_t n, const struct gf_spec *specs,
        size_t n_specs, const struct flow *pkt, uint32_t arrival_reg)
{
    struct sim_res hw = hw_run(rules, n, pkt, arrival_reg);

    return hw.verdict == SIM_MISS ? sw_run(specs, n_specs, &hw.pkt) : hw;
}

static struct flow
sim_pkt(uint8_t src_last, uint16_t dport, uint8_t tos)
{
    struct flow f;

    memset(&f, 0, sizeof f);
    f.dl_type = htons(ETH_TYPE_IP);
    f.nw_proto = IPPROTO_TCP;
    f.nw_src = htonl(0x0a000000 | src_last);
    f.tp_dst = htons(dport);
    f.nw_tos = tos;
    return f;
}

static void
test_pipeline_vs_software(void)
{
    /* Entries with start tag 0 live in several stages, as the mapper
     * produces them when earlier tables are full; C overlaps A's
     * continuation B; G overlaps C with a lower priority.  H rewrites
     * mid-chain and I, in a later stage, matches the rewritten value; D
     * rewrites in a terminal entry.  K rewrites mid-chain and nothing
     * continues it. */
    const struct gf_spec specs[] = {
        /* A */ { 0, 1, 0, 2, htonl(0x0a000001), 0, 0, 0, false },
        /* B */ { 1, 1, 2, GF_TAG_OUTPUT, 0, htons(80), 2, 0, false },
        /* C */ { 1, 5, 0, GF_TAG_OUTPUT, 0, htons(80), 9, 0, false },
        /* D */ { 3, 1, 0, GF_TAG_OUTPUT, htonl(0x0a000003), 0, 7,
                  htons(2222), false },
        /* E */ { 2, 1, 2, GF_TAG_DROP, 0, htons(81), 0, 0, false },
        /* F */ { 3, 1, 6, GF_TAG_OUTPUT, 0, 0, 5, 0, false },
        /* G */ { 1, 2, 0, GF_TAG_OUTPUT, 0, htons(80), 4, 0, false },
        /* H */ { 0, 1, 0, 4, htonl(0x0a000007), 0, 0, htons(8080), false },
        /* I */ { 2, 1, 4, GF_TAG_OUTPUT, 0, htons(8080), 6, 0, false },
        /* K */ { 0, 1, 0, 5, htonl(0x0a000008), 0, 0, htons(443), false },
    };
    const size_t n_specs = ARRAY_SIZE(specs);
    const struct flow pkts[] = {
        sim_pkt(1, 80, 0),   /* A then B: 2 (C, G also match the fields) */
        sim_pkt(1, 81, 0),   /* A then E: drop */
        sim_pkt(3, 80, 0),   /* C (stage 1) before D (stage 3), over G: 9 */
        sim_pkt(3, 22, 0),   /* D: 7, with tp_dst 2222 */
        sim_pkt(5, 80, 0),   /* C: 9 */
        sim_pkt(5, 22, 0),   /* miss */
        sim_pkt(1, 22, 0),   /* A, then nothing for tag 2: miss */
        sim_pkt(7, 22, 0),   /* H rewrites to 8080, I matches it: 6 */
    };
    const uint32_t expect[] = { 2, SIM_DROPPED, 9, 7, 9, SIM_MISS, SIM_MISS,
                                6 };
    const uint32_t arrivals[] = { 2, 4, 6, 0xff, 0xdeadbe02, UINT32_MAX };
    struct sim_rule rules[GF_HW_MAX_INFRA_RULES + ARRAY_SIZE(specs)];
    struct sim_res sw, hw;
    struct flow f;
    size_t n;

    /* The software model gives the intended answers. */
    for (size_t p = 0; p < ARRAY_SIZE(pkts); p++) {
        CHECK(sw_run(specs, n_specs, &pkts[p]).verdict == expect[p]);
    }
    CHECK(sw_run(specs, n_specs, &pkts[3]).pkt.tp_dst == htons(2222));
    CHECK(sw_run(specs, n_specs, &pkts[7]).pkt.tp_dst == htons(8080));

    /* The rule set agrees with software, verdict and packet, for every
     * packet that starts at tag 0 in software, whatever the TAG register
     * holds on arrival. */
    n = hw_build(rules, specs, n_specs, false);
    for (size_t p = 0; p < ARRAY_SIZE(pkts); p++) {
        sw = sw_run(specs, n_specs, &pkts[p]);
        for (uint32_t r = 0; r < 256; r++) {
            hw = hw_run(rules, n, &pkts[p], r);
            CHECK(sim_res_equal(&hw, &sw));
            CHECK(hw.pkt.nw_tos == pkts[p].nw_tos);
        }
        for (size_t r = 0; r < ARRAY_SIZE(arrivals); r++) {
            hw = hw_run(rules, n, &pkts[p], arrivals[r]);
            CHECK(sim_res_equal(&hw, &sw));
        }
    }

    /* Partial miss, the known difference: K rewrites, then no stage holds
     * tag 5.  Software hands the original packet on; hardware hands
     * software the rewritten one.  The paper's rulesets never rewrite a
     * field that a lookup restarted from table 0 would match differently,
     * so there both reach the same decision. */
    f = sim_pkt(8, 22, 0);
    sw = sw_run(specs, n_specs, &f);
    CHECK(sw.verdict == SIM_MISS && sw.pkt.tp_dst == htons(22));
    for (uint32_t r = 0; r < 256; r++) {
        hw = hw_run(rules, n, &f, r);
        CHECK(hw.verdict == SIM_MISS && hw.pkt.tp_dst == htons(443));
        CHECK(hw.pkt.nw_tos == 0);
    }

    /* A packet whose real TOS is not 0 starts at another tag in software
     * (here F's tag 6).  Hardware leaves it to software, unmodified. */
    f = sim_pkt(9, 22, 6);
    CHECK(sw_run(specs, n_specs, &f).verdict == 5);
    hw = hw_run(rules, n, &f, 0);
    CHECK(hw.verdict == SIM_MISS && !memcmp(&hw.pkt, &f, sizeof f));
    CHECK(hw_run(rules, n, &f, 6).verdict == SIM_MISS);
    /* So does a packet that is not IPv4. */
    f = sim_pkt(3, 22, 0);
    f.dl_type = htons(ETH_TYPE_ARP);
    CHECK(hw_run(rules, n, &f, 0).verdict == SIM_MISS);

    /* Negative control: without the init rule, stage 0 reads TAG as it
     * arrived, and a register that happens to hold 2 sends the packet into
     * A's continuation B instead of C. */
    n = hw_build(rules, specs, n_specs, true);
    CHECK(hw_run(rules, n, &pkts[4], 2).verdict == 2);
    CHECK(sw_run(specs, n_specs, &pkts[4]).verdict == 9);

    /* An entry that hardware cannot express.  C (stage 1, start tag 0)
     * also matches A's packets, so A cannot just be left out of hardware:
     * a packet that software gives to A would go on to stage 1 with TAG
     * still 0 and hit C. */
    {
        struct gf_spec punted[ARRAY_SIZE(specs)];
        struct sim_res e2e;

        n = hw_build(rules, specs + 1, n_specs - 1, false);
        CHECK(sw_run(specs, n_specs, &pkts[0]).verdict == 2);
        CHECK(hw_run(rules, n, &pkts[0], 0).verdict == 9);

        /* As a punt, A holds its position: the packet goes to software
         * unmodified, and software gets it right.  Every packet, every
         * register value, end to end. */
        memcpy(punted, specs, sizeof specs);
        punted[0].punt = true;
        n = hw_build(rules, punted, n_specs, false);
        hw = hw_run(rules, n, &pkts[0], 0);
        CHECK(hw.verdict == SIM_MISS && !memcmp(&hw.pkt, &pkts[0], sizeof f));
        for (size_t p = 0; p < ARRAY_SIZE(pkts); p++) {
            sw = sw_run(specs, n_specs, &pkts[p]);
            for (uint32_t r = 0; r < 256; r++) {
                e2e = e2e_run(rules, n, specs, n_specs, &pkts[p], r);
                CHECK(sim_res_equal(&e2e, &sw));
            }
        }
    }

    printf("pipeline vs software: ok\n");
}

static void
test_gigaflow_offload_main(int argc OVS_UNUSED, char *argv[] OVS_UNUSED)
{
    test_priorities();
    test_continue();
    test_continue_rewrites();
    test_continue_punts();
    test_output_terminal();
    test_drop_terminal();
    test_rejects();
    test_layout();
    test_pipeline_vs_software();
}

OVSTEST_REGISTER("test-gigaflow-offload", test_gigaflow_offload_main);
