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
    CHECK_REJECT(build(&m, &a, 0, &e), GF_HW_REJECT_TAG_MISMATCH);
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
test_continue_rejects(void)
{
    struct gf_hw_entry e;
    struct ofpbuf a;
    struct match m;

    make_match(&m, htons(ETH_TYPE_IP), 0, 0, 1);

    /* Output before the chain is complete. */
    ofpbuf_init(&a, 0);
    put_tag(&a, 2);
    put_output(&a, 3);
    CHECK_REJECT(build(&m, &a, 2, &e), GF_HW_REJECT_NONTERMINAL_OUTPUT);
    gf_hw_entry_uninit(&e);
    ofpbuf_uninit(&a);

    /* Tag written is not the next tag. */
    ofpbuf_init(&a, 0);
    put_tag(&a, 3);
    CHECK_REJECT(build(&m, &a, 2, &e), GF_HW_REJECT_TAG_MISMATCH);
    gf_hw_entry_uninit(&e);
    ofpbuf_uninit(&a);
    printf("continue rejects: ok\n");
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
    CHECK_REJECT(build(&m, &a, GF_TAG_OUTPUT, &e), GF_HW_REJECT_OUTPUT_COUNT);
    gf_hw_entry_uninit(&e);
    put_output(&a, 2);
    put_output(&a, 3);
    CHECK_REJECT(build(&m, &a, GF_TAG_OUTPUT, &e), GF_HW_REJECT_OUTPUT_COUNT);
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
    CHECK_REJECT(build(&m, &a, GF_TAG_OUTPUT, &e),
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
    CHECK_REJECT(build(&m, &a, GF_TAG_OUTPUT, &e),
                 GF_HW_REJECT_UNSUPPORTED_ACTION);
    gf_hw_entry_uninit(&e);
    ofpbuf_uninit(&a);

    /* Anything but rewrites and output. */
    ofpbuf_init(&a, 0);
    put_tag(&a, GF_TAG_OUTPUT);
    nl_msg_put_u32(&a, OVS_ACTION_ATTR_RECIRC, 1);
    put_output(&a, 2);
    CHECK_REJECT(build(&m, &a, GF_TAG_OUTPUT, &e),
                 GF_HW_REJECT_UNSUPPORTED_ACTION);
    gf_hw_entry_uninit(&e);
    ofpbuf_uninit(&a);

    /* Truncated action list. */
    ofpbuf_init(&a, 0);
    put_tag(&a, GF_TAG_OUTPUT);
    put_output(&a, 2);
    CHECK_REJECT(gf_hw_build_entry(&m, a.data, a.size - 2,
                                   &(struct gf_offload_info) {
                                       .is_gigaflow = true,
                                       .next_tag = GF_TAG_OUTPUT,
                                       .n_stages = N_STAGES },
                                   &e),
                 GF_HW_REJECT_MALFORMED_ACTION);
    gf_hw_entry_uninit(&e);
    ofpbuf_uninit(&a);
    printf("rejects: ok\n");
}

static void
test_gigaflow_offload_main(int argc OVS_UNUSED, char *argv[] OVS_UNUSED)
{
    test_priorities();
    test_continue();
    test_continue_rewrites();
    test_continue_rejects();
    test_output_terminal();
    test_drop_terminal();
    test_rejects();
}

OVSTEST_REGISTER("test-gigaflow-offload", test_gigaflow_offload_main);
