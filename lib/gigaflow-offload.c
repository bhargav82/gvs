/*
 * Gigaflow hardware rule builder.  See gigaflow-offload.h.
 */

#include <config.h>

#include "gigaflow-offload.h"

#include <string.h>

#include "coverage.h"
#include "netlink.h"
#include "odp-netlink.h"
#include "openvswitch/util.h"
#include "packets.h"
#include "util.h"

/* The mapper (gigaflow-config.h) and the offload contract (netdev-offload.h)
 * must agree on the terminal tags. */
BUILD_ASSERT_DECL(GF_TAG_OUTPUT == OUTPUT_TABLE_ID);
BUILD_ASSERT_DECL(GF_TAG_DROP == DROP_TABLE_ID);

COVERAGE_DEFINE(gigaflow_hw_offloaded);
COVERAGE_DEFINE(gigaflow_hw_punted);
COVERAGE_DEFINE(gigaflow_hw_punt_tag);
COVERAGE_DEFINE(gigaflow_hw_punt_output);
COVERAGE_DEFINE(gigaflow_hw_punt_action);
COVERAGE_DEFINE(gigaflow_hw_punt_hw_action);
COVERAGE_DEFINE(gigaflow_hw_punt_hw_install);
COVERAGE_DEFINE(gigaflow_hw_refused);
COVERAGE_DEFINE(gigaflow_hw_ref_not_ipv4);
COVERAGE_DEFINE(gigaflow_hw_ref_match);
COVERAGE_DEFINE(gigaflow_hw_ref_port_off);
COVERAGE_DEFINE(gigaflow_hw_ref_other);
COVERAGE_DEFINE(gigaflow_hw_port_disabled);

const char *
gf_hw_reject_to_string(enum gf_hw_reject r)
{
    switch (r) {
    case GF_HW_OK:
        return "ok";
    case GF_HW_REJECT_NOT_GIGAFLOW:
        return "not a gigaflow entry";
    case GF_HW_REJECT_BAD_STAGE:
        return "stage out of range";
    case GF_HW_REJECT_BAD_PRIORITY:
        return "priority out of range";
    case GF_HW_REJECT_BAD_START_TAG:
        return "start tag is not an exact TOS match";
    case GF_HW_REJECT_NOT_IPV4:
        return "not IPv4";
    case GF_HW_REJECT_TAG_MISMATCH:
        return "tag written differs from next tag";
    case GF_HW_REJECT_NONTERMINAL_OUTPUT:
        return "non-terminal entry has an output";
    case GF_HW_REJECT_OUTPUT_COUNT:
        return "output entry needs exactly one output";
    case GF_HW_REJECT_UNSUPPORTED_ACTION:
        return "unsupported action";
    case GF_HW_REJECT_MALFORMED_ACTION:
        return "malformed action";
    case GF_HW_REJECT_HW_ACTIONS:
        return "actions not supported by hardware";
    case GF_HW_REJECT_HW_INSTALL:
        return "hardware rejected the rule";
    case GF_HW_REJECT_HW_MATCH:
        return "match not supported by hardware";
    case GF_HW_REJECT_STAGE_COUNT:
        return "stage count changed";
    case GF_HW_REJECT_PORT_OFF:
        return "gigaflow offload is off on the port";
    }
    return "unknown";
}

static void
put_ipv4_masked(struct ofpbuf *buf, const struct ovs_key_ipv4 *key,
                const struct ovs_key_ipv4 *mask)
{
    size_t ofs = nl_msg_start_nested(buf, OVS_ACTION_ATTR_SET_MASKED);
    uint8_t *data = nl_msg_put_unspec_uninit(buf, OVS_KEY_ATTR_IPV4,
                                             2 * sizeof *key);

    memcpy(data, key, sizeof *key);
    memcpy(data + sizeof *key, mask, sizeof *mask);
    nl_msg_end_nested(buf, ofs);
}

/* Copies the actions of a Gigaflow entry into 'out' without the tag write
 * (the TOS bits of a masked set(ipv4)).  Stores the tag the actions write in
 * '*written_tag' (unchanged if they write none), and counts outputs and
 * header rewrites. */
static enum gf_hw_reject
strip_tag_write(const struct nlattr *actions, size_t actions_len,
                struct ofpbuf *out, uint8_t *written_tag,
                int *n_outputs, bool *rewrites)
{
    const struct nlattr *nla;
    size_t left;

    NL_ATTR_FOR_EACH (nla, left, actions, actions_len) {
        switch (nl_attr_type(nla)) {
        case OVS_ACTION_ATTR_OUTPUT:
            (*n_outputs)++;
            ofpbuf_put(out, nla, NLA_ALIGN(nla->nla_len));
            break;

        case OVS_ACTION_ATTR_SET_MASKED: {
            const struct nlattr *key = nl_attr_get(nla);
            struct ovs_key_ipv4 k, m;

            size_t key_size;

            if (nl_attr_get_size(nla) < NLA_HDRLEN) {
                return GF_HW_REJECT_MALFORMED_ACTION;
            }
            key_size = nl_attr_get_size(key);
            if (key_size % 2) {
                return GF_HW_REJECT_MALFORMED_ACTION;
            }
            if (nl_attr_type(key) != OVS_KEY_ATTR_IPV4) {
                /* The mapper's commit can emit a masked set whose mask is
                 * all zeros, which changes nothing: leave it out. */
                if (!is_all_zeros((const uint8_t *) nl_attr_get(key)
                                  + key_size / 2, key_size / 2)) {
                    *rewrites = true;
                    ofpbuf_put(out, nla, NLA_ALIGN(nla->nla_len));
                }
                break;
            }
            if (key_size != 2 * sizeof k) {
                return GF_HW_REJECT_MALFORMED_ACTION;
            }
            memcpy(&k, nl_attr_get(key), sizeof k);
            memcpy(&m, (const uint8_t *) nl_attr_get(key) + sizeof k,
                   sizeof m);
            if (m.ipv4_tos) {
                /* The mapper writes the whole byte; anything else is a real
                 * DSCP/ECN rewrite that the tag would clobber. */
                if (m.ipv4_tos != 0xff) {
                    return GF_HW_REJECT_UNSUPPORTED_ACTION;
                }
                *written_tag = k.ipv4_tos;
                k.ipv4_tos = 0;
                m.ipv4_tos = 0;
            }
            if (!is_all_zeros(&m, sizeof m)) {
                *rewrites = true;
                put_ipv4_masked(out, &k, &m);
            }
            break;
        }

        case OVS_ACTION_ATTR_SET:
            /* The mapper commits masked sets.  An unmasked set(ipv4) would
             * write TOS together with other fields. */
            if (nl_attr_type(nl_attr_get(nla)) == OVS_KEY_ATTR_IPV4) {
                return GF_HW_REJECT_UNSUPPORTED_ACTION;
            }
            /* fall through */
        case OVS_ACTION_ATTR_PUSH_VLAN:
        case OVS_ACTION_ATTR_POP_VLAN:
            *rewrites = true;
            ofpbuf_put(out, nla, NLA_ALIGN(nla->nla_len));
            break;

        default:
            return GF_HW_REJECT_UNSUPPORTED_ACTION;
        }
    }
    return left ? GF_HW_REJECT_MALFORMED_ACTION : GF_HW_OK;
}

enum gf_hw_reject
gf_hw_build_entry(const struct match *match,
                  const struct nlattr *actions, size_t actions_len,
                  const struct gf_offload_info *gf,
                  struct gf_hw_entry *e)
{
    enum gf_hw_reject r;
    bool rewrites = false;
    uint8_t written_tag;
    int n_outputs = 0;

    memset(e, 0, sizeof *e);
    ofpbuf_init(&e->actions, 0);

    if (!gf || !gf->is_gigaflow) {
        return GF_HW_REJECT_NOT_GIGAFLOW;
    }
    if (gf->n_stages > GIGAFLOW_TABLES_LIMIT
        || match->table_id >= gf->n_stages) {
        return GF_HW_REJECT_BAD_STAGE;
    }
    if (match->gf_priority >= GIGAFLOW_PRIORITIES_LIMIT) {
        return GF_HW_REJECT_BAD_PRIORITY;
    }
    if (match->wc.masks.nw_tos != 0xff
        || match->flow.nw_tos >= GF_TAG_DROP) {
        return GF_HW_REJECT_BAD_START_TAG;
    }
    if (match->wc.masks.dl_type
        && match->flow.dl_type != htons(ETH_TYPE_IP)) {
        /* The root rule admits only IPv4, as only IPv4 can carry the tag in
         * software. */
        return GF_HW_REJECT_NOT_IPV4;
    }

    e->start_tag = match->flow.nw_tos;
    e->group = gf_hw_stage_group(match->table_id);
    e->priority = gf_hw_entry_priority(match->gf_priority);
    e->match = *match;
    e->match.flow.nw_tos = 0;
    e->match.wc.masks.nw_tos = 0;
    e->punt_group = gf_hw_fallback_group(gf->n_stages);

    /* From here on the entry has a valid position: if its actions cannot be
     * expressed, it becomes a punt (see gigaflow-offload.h). */

    if (gf->next_tag == GF_TAG_DROP) {
        /* The traversal ends in a drop: drop in hardware, as the original
         * FPGA did.  The actions are not used.  For a drop, xlate records no
         * final flow, so the mapper composes the tag write against an empty
         * flow: it writes no tag 254 and appends OUTPUT to port 0.  The
         * offload info still says DROP, and that is what the entry means. */
        e->kind = GF_HW_DROP;
        return GF_HW_OK;
    }

    /* Software continues with whatever the actions leave in TOS. */
    written_tag = e->start_tag;
    r = strip_tag_write(actions, actions_len, &e->actions, &written_tag,
                        &n_outputs, &rewrites);
    if (r == GF_HW_OK && written_tag != gf->next_tag) {
        r = GF_HW_REJECT_TAG_MISMATCH;
    }
    if (r == GF_HW_OK && gf->next_tag == GF_TAG_OUTPUT && n_outputs != 1) {
        r = GF_HW_REJECT_OUTPUT_COUNT;
    }
    if (r == GF_HW_OK && gf->next_tag != GF_TAG_OUTPUT && n_outputs) {
        r = GF_HW_REJECT_NONTERMINAL_OUTPUT;
    }
    if (r != GF_HW_OK) {
        gf_hw_entry_make_punt(e, r);
        return GF_HW_OK;
    }
    e->has_rewrites = rewrites;

    if (gf->next_tag == GF_TAG_OUTPUT) {
        e->kind = GF_HW_OUTPUT;
    } else {
        /* Rewrites run here, before the next stage, as in software and on
         * the original FPGA.  See "Partial miss" in gigaflow-offload.h. */
        e->kind = GF_HW_CONTINUE;
        e->next_tag = gf->next_tag;
        /* Software continues with the next Gigaflow table, as does the
         * stage default.  After the last stage: the fallback. */
        e->next_group = gf_hw_stage_group(match->table_id) + 1;
    }
    return GF_HW_OK;
}

/* Turns an entry that gf_hw_build_entry() accepted into a punt, for
 * 'reason': a provider calls this when it cannot express the entry's
 * actions or the hardware rejects its rule.  The entry keeps its position
 * (group, priority, start tag, match). */
void
gf_hw_entry_make_punt(struct gf_hw_entry *e, enum gf_hw_reject reason)
{
    e->kind = GF_HW_PUNT;
    e->punt_reason = reason;
    e->next_tag = 0;
    e->next_group = 0;
    e->has_rewrites = false;
    ofpbuf_clear(&e->actions);
}

/* Counts an entry whose rule (its own, or a punt) is in hardware.  See
 * gigaflow-offload.h. */
void
gf_hw_count_installed(const struct gf_hw_entry *e)
{
    if (e->kind != GF_HW_PUNT) {
        COVERAGE_INC(gigaflow_hw_offloaded);
        return;
    }
    COVERAGE_INC(gigaflow_hw_punted);
    switch (e->punt_reason) {
    case GF_HW_REJECT_TAG_MISMATCH:
        COVERAGE_INC(gigaflow_hw_punt_tag);
        break;
    case GF_HW_REJECT_NONTERMINAL_OUTPUT:
    case GF_HW_REJECT_OUTPUT_COUNT:
        COVERAGE_INC(gigaflow_hw_punt_output);
        break;
    case GF_HW_REJECT_UNSUPPORTED_ACTION:
    case GF_HW_REJECT_MALFORMED_ACTION:
        COVERAGE_INC(gigaflow_hw_punt_action);
        break;
    case GF_HW_REJECT_HW_ACTIONS:
        COVERAGE_INC(gigaflow_hw_punt_hw_action);
        break;
    case GF_HW_REJECT_HW_INSTALL:
        COVERAGE_INC(gigaflow_hw_punt_hw_install);
        break;
    case GF_HW_OK:
    case GF_HW_REJECT_NOT_GIGAFLOW:
    case GF_HW_REJECT_BAD_STAGE:
    case GF_HW_REJECT_BAD_PRIORITY:
    case GF_HW_REJECT_BAD_START_TAG:
    case GF_HW_REJECT_NOT_IPV4:
    case GF_HW_REJECT_HW_MATCH:
    case GF_HW_REJECT_STAGE_COUNT:
    case GF_HW_REJECT_PORT_OFF:
        /* Never a punt reason. */
        break;
    }
}

/* Counts an entry that gets no rule, for 'reason'.  See
 * gigaflow-offload.h. */
void
gf_hw_count_refused(enum gf_hw_reject reason)
{
    COVERAGE_INC(gigaflow_hw_refused);
    switch (reason) {
    case GF_HW_REJECT_NOT_IPV4:
        COVERAGE_INC(gigaflow_hw_ref_not_ipv4);
        break;
    case GF_HW_REJECT_HW_MATCH:
        COVERAGE_INC(gigaflow_hw_ref_match);
        break;
    case GF_HW_REJECT_PORT_OFF:
        COVERAGE_INC(gigaflow_hw_ref_port_off);
        break;
    case GF_HW_OK:
    case GF_HW_REJECT_NOT_GIGAFLOW:
    case GF_HW_REJECT_BAD_STAGE:
    case GF_HW_REJECT_BAD_PRIORITY:
    case GF_HW_REJECT_BAD_START_TAG:
    case GF_HW_REJECT_STAGE_COUNT:
    case GF_HW_REJECT_TAG_MISMATCH:
    case GF_HW_REJECT_NONTERMINAL_OUTPUT:
    case GF_HW_REJECT_OUTPUT_COUNT:
    case GF_HW_REJECT_UNSUPPORTED_ACTION:
    case GF_HW_REJECT_MALFORMED_ACTION:
    case GF_HW_REJECT_HW_ACTIONS:
    case GF_HW_REJECT_HW_INSTALL:
        COVERAGE_INC(gigaflow_hw_ref_other);
        break;
    }
}

void
gf_hw_count_port_disabled(void)
{
    COVERAGE_INC(gigaflow_hw_port_disabled);
}

void
gf_hw_entry_uninit(struct gf_hw_entry *e)
{
    ofpbuf_uninit(&e->actions);
}

/* Fills 'rules' with the default rules of a pipeline of 'n_stages' stages
 * and returns how many there are (0 if 'n_stages' is out of range).
 *
 *   - root: an IPv4 packet with TOS 0 enters the pipeline.  Software starts
 *     its lookup with tag = the packet's TOS, so only these packets start
 *     at tag 0; any other packet misses here and goes to software, which
 *     handles it exactly as before.
 *   - init: TAG = 0.  The register is not defined on arrival (mlx5), and
 *     stage 0 matches TAG like every other stage.
 *   - stage k default: a packet that matches no entry of stage k goes on to
 *     stage k + 1 with TAG unchanged, as gigaflow_lookup_batch() goes on to
 *     the next Gigaflow table.  After the last stage it reaches the empty
 *     fallback group, where the miss goes to software. */
size_t
gf_hw_infra_rules(uint32_t n_stages,
                  struct gf_hw_infra_rule rules[GF_HW_MAX_INFRA_RULES])
{
    size_t n = 0;

    if (!n_stages || n_stages > GIGAFLOW_TABLES_LIMIT) {
        return 0;
    }
    rules[n++] = (struct gf_hw_infra_rule) {
        .kind = GF_HW_INFRA_ROOT,
        .group = GF_HW_GROUP_ROOT, .priority = 0,
        .jump_group = GF_HW_GROUP_INIT,
    };
    rules[n++] = (struct gf_hw_infra_rule) {
        .kind = GF_HW_INFRA_INIT,
        .group = GF_HW_GROUP_INIT, .priority = 0,
        .jump_group = gf_hw_stage_group(0),
    };
    for (uint32_t k = 0; k < n_stages; k++) {
        rules[n++] = (struct gf_hw_infra_rule) {
            .kind = GF_HW_INFRA_STAGE_DEFAULT,
            .group = gf_hw_stage_group(k), .priority = GF_HW_PRIO_DEFAULT,
            .jump_group = gf_hw_stage_group(k) + 1,
        };
    }
    return n;
}

const char *
gf_hw_infra_kind_to_string(enum gf_hw_infra_kind kind)
{
    switch (kind) {
    case GF_HW_INFRA_ROOT:          return "root";
    case GF_HW_INFRA_INIT:          return "init";
    case GF_HW_INFRA_STAGE_DEFAULT: return "stage default";
    }
    return "unknown";
}
