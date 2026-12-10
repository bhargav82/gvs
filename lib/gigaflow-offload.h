/*
 * Gigaflow hardware rule builder.
 *
 * Turns one Gigaflow cache entry (match + ODP actions + offload info) into a
 * hardware-neutral rule for a pipeline of flow groups that mirrors the
 * software Gigaflow lookup (gigaflow_lookup_batch()):
 *
 *   group 0        root:     IPv4 with TOS 0 -> JUMP(1); anything else
 *                            misses and goes to software
 *   group 1        init:     SET_TAG(0) -> JUMP(2)
 *   group 2 + k    stage k:  entries of Gigaflow table k, matching TAG
 *                            exactly; a lowest-priority default
 *                            -> JUMP(2 + k + 1), leaving TAG unchanged
 *   group 2 + N    fallback: empty; the packet goes to software
 *
 * Software Gigaflow carries the continuation tag (the OpenFlow table at which
 * the next segment starts) in the IPv4 TOS byte: an entry matches TOS ==
 * start tag, and its actions set TOS to the next tag.  The hardware pipeline
 * carries the same tag in a TAG register instead, as the original FPGA
 * offload did with P4 metadata:
 *
 *   - the entry's exact TOS match becomes a TAG match;
 *   - the TOS write in its set(ipv4) action becomes SET_TAG;
 *   - the packet's TOS byte is never matched or written in hardware.
 *
 * A fresh packet starts software lookup with tag = its real TOS.  The root
 * rule admits only IPv4 packets with TOS 0, and the init rule sets TAG to 0,
 * so hardware only handles packets that software would also start at tag
 * 0.  Every other packet goes to software unchanged.
 *
 * A stage hit sets TAG to the entry's next tag and jumps to the next stage.
 * A stage miss jumps to the next stage with TAG unchanged.  This is the
 * same walk as software, stage by stage.
 *
 * Rewrites run in the entry that has them, terminal or not, as on the
 * original FPGA (set_ethernet/set_ip/set_transport in every table).  Software
 * also runs each stage's actions before the next stage looks the packet up,
 * so later stages match the rewritten headers in both.
 *
 * Partial miss: when a later stage misses, software drops its working copy
 * and hands the original packet to the Megaflow cache, but hardware hands
 * software the packet with the earlier stages' rewrites applied.  Like the
 * original offload, this assumes what the paper's evaluation rulesets
 * satisfy: no traversal rewrites, before its last segment, a field that a
 * lookup restarted from table 0 would match differently.  A ruleset that
 * breaks this can be misforwarded on a partial miss.
 *
 * Drops: an entry whose next tag is DROP (the chain's last segment ends in
 * a drop) becomes a hardware DROP, as on the original FPGA.  Its actions are
 * not used.
 *
 * Punts: every entry with a valid position in the pipeline (stage, priority,
 * start tag) gets exactly one rule there.  If its actions cannot be
 * expressed, the rule is a punt: the entry's match and tag, then JUMP to the
 * empty fallback group, so the packet goes to software, which hits the
 * entry.  Without it, hardware would go on to the next stage with the tag
 * unchanged, and a later stage's entry with the same start tag could take a
 * packet that software gives to this one.  Entries without a valid position
 * (and non-IPv4 entries, which the root rule keeps out) get no rule.
 *
 * This file has no DPDK dependency; the rte_flow emitter lives in
 * netdev-offload-dpdk.c.
 */

#ifndef GIGAFLOW_OFFLOAD_H
#define GIGAFLOW_OFFLOAD_H 1

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "gigaflow-config.h"
#include "netdev-offload.h"
#include "openvswitch/match.h"
#include "openvswitch/ofpbuf.h"

struct nlattr;

#define GF_HW_GROUP_ROOT       0
#define GF_HW_GROUP_INIT       1
#define GF_HW_GROUP_STAGE0     2

/* Smaller value = higher priority.  Software tries gf_priority 63 first,
 * so it gets the highest hardware priority.  The stage default sits below
 * every entry of its stage. */
#define GF_HW_PRIO_ENTRY_BASE  1
#define GF_HW_PRIO_DEFAULT \
    (GF_HW_PRIO_ENTRY_BASE + GIGAFLOW_PRIORITIES_LIMIT)

#define GF_HW_TAG_INDEX        0    /* TAG register index; mlx5 maps it to the
                                     * first free REG_C_x from REG_C_2. */
#define GF_HW_TAG_INIT         0    /* Tag of a packet that has not hit. */

static inline uint32_t
gf_hw_stage_group(uint32_t stage)
{
    return GF_HW_GROUP_STAGE0 + stage;
}

static inline uint32_t
gf_hw_fallback_group(uint32_t n_stages)
{
    return GF_HW_GROUP_STAGE0 + n_stages;
}

static inline uint32_t
gf_hw_entry_priority(uint32_t gf_priority)
{
    return GF_HW_PRIO_ENTRY_BASE
           + (GIGAFLOW_PRIORITIES_LIMIT - 1 - gf_priority);
}

enum gf_hw_kind {
    GF_HW_CONTINUE,     /* Header rewrites, SET_TAG(next_tag),
                         * JUMP(next_group). */
    GF_HW_OUTPUT,       /* Header rewrites, then OUTPUT. */
    GF_HW_DROP,         /* DROP. */
    GF_HW_PUNT,         /* JUMP(punt_group): the packet goes to software. */
};

enum gf_hw_reject {
    GF_HW_OK = 0,
    GF_HW_REJECT_NOT_GIGAFLOW,
    GF_HW_REJECT_BAD_STAGE,           /* Stage >= number of stages. */
    GF_HW_REJECT_BAD_PRIORITY,
    GF_HW_REJECT_BAD_START_TAG,       /* TOS is not an exact tag match. */
    GF_HW_REJECT_NOT_IPV4,            /* Root rule admits only IPv4. */
    GF_HW_REJECT_TAG_MISMATCH,        /* TOS write != offload next tag. */
    GF_HW_REJECT_NONTERMINAL_OUTPUT,
    GF_HW_REJECT_OUTPUT_COUNT,        /* OUTPUT entry needs exactly one. */
    GF_HW_REJECT_UNSUPPORTED_ACTION,
    GF_HW_REJECT_MALFORMED_ACTION,
    /* Punts set by providers (gf_hw_entry_make_punt()). */
    GF_HW_REJECT_HW_ACTIONS,          /* Provider cannot express actions. */
    GF_HW_REJECT_HW_INSTALL,          /* Hardware rejected the rule. */
    /* No rule, set by providers. */
    GF_HW_REJECT_HW_MATCH,            /* Provider cannot express the match. */
    GF_HW_REJECT_STAGE_COUNT,         /* Mapped for another stage count than
                                       * the port's pipeline. */
    GF_HW_REJECT_PORT_OFF,            /* Gigaflow offload is off on the port
                                       * until the next flush. */
};

const char *gf_hw_reject_to_string(enum gf_hw_reject);

struct gf_hw_entry {
    uint32_t group;
    uint32_t priority;
    uint8_t start_tag;          /* TAG value to match. */
    enum gf_hw_kind kind;

    /* GF_HW_CONTINUE only. */
    uint8_t next_tag;
    uint32_t next_group;

    /* GF_HW_PUNT: why the entry's actions are not in hardware, and the group
     * to jump to (the fallback group). */
    enum gf_hw_reject punt_reason;
    uint32_t punt_group;

    /* The entry's match with the tag (the TOS byte) removed.  Everything
     * else is unchanged and still to be translated by the provider. */
    struct match match;

    /* The entry's ODP actions with the tag write removed, ready for the
     * provider's normal action parser: header rewrites, then for
     * GF_HW_OUTPUT one OUTPUT.  The provider appends SET_TAG and JUMP for
     * GF_HW_CONTINUE.  Empty for GF_HW_DROP and GF_HW_PUNT. */
    struct ofpbuf actions;
    bool has_rewrites;
};

/* Returns GF_HW_OK with 'kind' set, GF_HW_PUNT included, or the reason the
 * entry gets no rule at all. */
enum gf_hw_reject gf_hw_build_entry(const struct match *,
                                    const struct nlattr *actions,
                                    size_t actions_len,
                                    const struct gf_offload_info *,
                                    struct gf_hw_entry *);
void gf_hw_entry_make_punt(struct gf_hw_entry *, enum gf_hw_reject reason);
void gf_hw_entry_uninit(struct gf_hw_entry *);

/* Per-port default rules.  They match any packet from the port, except the
 * root rule, which matches IPv4 with TOS 0 only. */
enum gf_hw_infra_kind {
    GF_HW_INFRA_ROOT,           /* IPv4, TOS 0 -> JUMP(init). */
    GF_HW_INFRA_INIT,           /* SET_TAG(GF_HW_TAG_INIT), JUMP(stage 0). */
    GF_HW_INFRA_STAGE_DEFAULT,  /* JUMP(next stage), TAG unchanged. */
};

struct gf_hw_infra_rule {
    enum gf_hw_infra_kind kind;
    uint32_t group;
    uint32_t priority;
    uint32_t jump_group;
};

#define GF_HW_MAX_INFRA_RULES (2 + GIGAFLOW_TABLES_LIMIT)

/* Counters ("ovs-appctl coverage/show"), one event per Gigaflow entry
 * handed to an offload provider, plus port events:
 *
 *   gigaflow_hw_offloaded       the entry's own rule is in hardware
 *   gigaflow_hw_punted          a punt holds its position (reasons below)
 *     gigaflow_hw_punt_tag        tag write differs from the next tag
 *     gigaflow_hw_punt_output     output before the last segment, or not
 *                                 exactly one output in the last
 *     gigaflow_hw_punt_action     unsupported or malformed action
 *     gigaflow_hw_punt_hw_action  rewrites/output the provider cannot
 *                                 express
 *     gigaflow_hw_punt_hw_install hardware rejected the entry's rule
 *   gigaflow_hw_refused         no rule at all: software only
 *     gigaflow_hw_ref_not_ipv4    not IPv4 (kept out by the root rule)
 *     gigaflow_hw_ref_match       match the provider cannot express
 *     gigaflow_hw_ref_port_off    Gigaflow offload is off on the port
 *     gigaflow_hw_ref_other       stage, priority or start tag out of
 *                                 range, or stage count changed
 *   gigaflow_hw_port_disabled   Gigaflow offload turned off on a port
 *                               (default rules failed, or a position no
 *                               rule could hold)
 *
 * gigaflow_hw_punted / (offloaded + punted) is the share of the
 * hardware-resident entries that send their packets to software. */
void gf_hw_count_installed(const struct gf_hw_entry *);
void gf_hw_count_refused(enum gf_hw_reject);
void gf_hw_count_port_disabled(void);

size_t gf_hw_infra_rules(uint32_t n_stages,
                         struct gf_hw_infra_rule rules[GF_HW_MAX_INFRA_RULES]);
const char *gf_hw_infra_kind_to_string(enum gf_hw_infra_kind);

#endif /* gigaflow-offload.h */
