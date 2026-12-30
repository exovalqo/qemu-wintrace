/*
 * qemu-wintrace TCG plugin
 *
 * Records guest system-call boundaries and (optionally) call/return
 * instructions from a full-system x86_64 QEMU guest as JSON Lines.
 *
 * The plugin only observes; it never changes guest state.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include <glib.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <qemu-plugin.h>

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

#define WT_PLUGIN_NAME "qemu-wintrace"
#define WT_PLUGIN_VERSION "0.1.0"
#define WT_MAX_PENDING 1024

/* ------------------------------------------------------------------ */
/* Configuration                                                      */
/* ------------------------------------------------------------------ */

typedef struct {
    bool syscalls;
    bool calls;
    bool stack_args;
} PluginConfig;

static PluginConfig cfg = {
    .syscalls = true,
    .calls = false,
    .stack_args = true,
};

/* ------------------------------------------------------------------ */
/* Registers and per-vCPU state                                       */
/* ------------------------------------------------------------------ */

/* x86 encoding order, used by the ModRM decoder. */
enum {
    REG_RAX = 0,
    REG_RCX,
    REG_RDX,
    REG_RBX,
    REG_RSP,
    REG_RBP,
    REG_RSI,
    REG_RDI,
    REG_R8,
    REG_R9,
    REG_R10,
    REG_R11,
    REG_R12,
    REG_R13,
    REG_R14,
    REG_R15,
    REG_COUNT,
};

static const char *const gpr_names[REG_COUNT] = {
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15",
};

typedef struct {
    struct qemu_plugin_register *gpr[REG_COUNT];
    struct qemu_plugin_register *cs;
    GByteArray *scratch; /* register reads */
    GByteArray *membuf;  /* memory reads */
} VcpuState;

static VcpuState **vcpu_states;
static unsigned int vcpu_states_len;

static VcpuState *get_vcpu(unsigned int vcpu_index)
{
    if (vcpu_index >= vcpu_states_len) {
        return NULL;
    }
    return vcpu_states[vcpu_index];
}

static bool read_reg_u64(VcpuState *vs, struct qemu_plugin_register *reg,
                         uint64_t *out)
{
    int n;
    int copy;
    uint64_t value = 0;
    int i;

    if (!reg || !vs->scratch) {
        return false;
    }
    g_byte_array_set_size(vs->scratch, 0);
    n = qemu_plugin_read_register(reg, vs->scratch);
    if (n <= 0 || (unsigned int) n > vs->scratch->len) {
        return false;
    }
    copy = n < 8 ? n : 8;
    for (i = 0; i < copy; i++) {
        value |= ((uint64_t) vs->scratch->data[i]) << (8 * i);
    }
    *out = value;
    return true;
}

static bool read_gpr(VcpuState *vs, unsigned int index, uint64_t *out)
{
    if (index >= REG_COUNT) {
        return false;
    }
    return read_reg_u64(vs, vs->gpr[index], out);
}

static bool read_mem_u64(VcpuState *vs, uint64_t addr, uint64_t *out)
{
    int i;
    uint64_t value = 0;

    if (!vs->membuf) {
        return false;
    }
    g_byte_array_set_size(vs->membuf, 0);
    if (!qemu_plugin_read_memory_vaddr(addr, vs->membuf, 8)) {
        return false;
    }
    if (vs->membuf->len < 8) {
        return false;
    }
    for (i = 0; i < 8; i++) {
        value |= ((uint64_t) vs->membuf->data[i]) << (8 * i);
    }
    *out = value;
    return true;
}

/* Returns true when the current CS selector grants ring 3. If the CS
 * register is unavailable the callback falls back to "assume yes". */
static bool in_user_mode(VcpuState *vs)
{
    uint64_t cs = 0;

    if (!vs->cs) {
        return true;
    }
    if (!read_reg_u64(vs, vs->cs, &cs)) {
        return true;
    }
    return (cs & 3) == 3;
}

/* ------------------------------------------------------------------ */
/* Output                                                             */
/* ------------------------------------------------------------------ */

typedef enum {
    EV_OTHER = 0,
    EV_SYSCALL,
    EV_SYSRET,
    EV_CALL,
    EV_RET,
} EventKind;

static GMutex log_lock;
static uint64_t event_seq;
static uint64_t count_syscalls;
static uint64_t count_sysrets;
static uint64_t count_calls;
static uint64_t count_rets;

static int64_t now_us(void)
{
    return (int64_t) g_get_monotonic_time();
}

/*
 * Emit one JSON object. @body_fmt supplies the fields between "v" and the
 * trailing "seq". The mutex keeps lines intact when several vCPUs emit at
 * the same time and defines the global "seq" order.
 */
static void emit_event(EventKind kind, const char *body_fmt, ...)
    G_GNUC_PRINTF(2, 3);

static void emit_event(EventKind kind, const char *body_fmt, ...)
{
    va_list ap;
    gchar *body;
    gchar *line;

    va_start(ap, body_fmt);
    g_mutex_lock(&log_lock);
    event_seq++;
    switch (kind) {
    case EV_SYSCALL:
        count_syscalls++;
        break;
    case EV_SYSRET:
        count_sysrets++;
        break;
    case EV_CALL:
        count_calls++;
        break;
    case EV_RET:
        count_rets++;
        break;
    default:
        break;
    }
    body = g_strdup_vprintf(body_fmt, ap);
    va_end(ap);
    line = g_strdup_printf("{\"v\":1,%s,\"seq\":%" PRIu64 "}\n",
                           body, event_seq);
    qemu_plugin_outs(line);
    g_free(line);
    g_free(body);
    g_mutex_unlock(&log_lock);
}

/* ------------------------------------------------------------------ */
/* Decoded instruction metadata                                       */
/* ------------------------------------------------------------------ */

typedef enum {
    INS_SYSCALL = 1,
    INS_SYSRET,
    INS_CALL_DIRECT,
    INS_CALL_REG,
    INS_CALL_MEM,
    INS_RET_NEAR,
} InsnKind;

typedef struct {
    uint64_t pc;
    uint64_t next_pc;
    uint64_t direct_target; /* INS_CALL_DIRECT */
    uint8_t kind;
    uint8_t modrm;
    uint8_t sib;
    uint8_t has_sib;
    uint8_t rex;
    uint8_t rip_relative;
    uint8_t ea_valid;
    int32_t disp;
} InsnMeta;

/* Every translated instrumentation site is tracked so it can be freed on a
 * translation-cache flush (all vCPUs are stopped then) and at exit. */
static GPtrArray *all_meta;

static InsnMeta *meta_alloc(void)
{
    InsnMeta *m = g_new0(InsnMeta, 1);
    g_mutex_lock(&log_lock);
    g_ptr_array_add(all_meta, m);
    g_mutex_unlock(&log_lock);
    return m;
}

static bool is_legacy_prefix(uint8_t b)
{
    switch (b) {
    case 0xF0: case 0xF2: case 0xF3:
    case 0x2E: case 0x36: case 0x3E: case 0x26:
    case 0x64: case 0x65: case 0x66: case 0x67:
        return true;
    default:
        return false;
    }
}

/* Decode the small subset of x86_64 instructions we care about. Returns
 * NULL for everything else. */
static InsnMeta *decode_insn(const uint8_t *bytes, size_t len, uint64_t pc)
{
    size_t pos = 0;
    uint8_t rex = 0;
    bool has_67 = false;
    bool has_seg_override = false;
    uint8_t opcode;

    if (len < 2 || len > 15) {
        return NULL;
    }

    while (pos < len) {
        uint8_t b = bytes[pos];
        if (is_legacy_prefix(b)) {
            if (b == 0x67) {
                has_67 = true;
            }
            if (b == 0x64 || b == 0x65) {
                has_seg_override = true;
            }
            pos++;
        } else if (b >= 0x40 && b <= 0x4F) {
            rex = b;
            pos++;
        } else {
            break;
        }
    }
    if (pos >= len) {
        return NULL;
    }
    opcode = bytes[pos];

    /* syscall / sysret / sysenter / sysexit are only meaningful without
     * legacy prefixes, which is how Windows emits them. */
    if (pos == 0 && len >= 2 && bytes[0] == 0x0F) {
        if (bytes[1] == 0x05 && cfg.syscalls) {
            InsnMeta *m = meta_alloc();
            m->pc = pc;
            m->next_pc = pc + len;
            m->kind = INS_SYSCALL;
            return m;
        }
        if (bytes[1] == 0x07 && cfg.syscalls) {
            InsnMeta *m = meta_alloc();
            m->pc = pc;
            m->next_pc = pc + len;
            m->kind = INS_SYSRET;
            return m;
        }
        return NULL;
    }

    if (!cfg.calls) {
        return NULL;
    }

    /* E8 rel32: direct near call. */
    if (opcode == 0xE8) {
        int32_t rel;
        InsnMeta *m;
        if (pos + 5 > len) {
            return NULL;
        }
        memcpy(&rel, bytes + pos + 1, 4);
        m = meta_alloc();
        m->pc = pc;
        m->next_pc = pc + len;
        m->kind = INS_CALL_DIRECT;
        m->direct_target = (uint64_t) ((int64_t) (pc + len) + (int64_t) rel);
        return m;
    }

    /* C3 / C2 iw: near return. Far returns are ignored. */
    if (opcode == 0xC3 || opcode == 0xC2) {
        InsnMeta *m;
        if (opcode == 0xC2 && pos + 3 > len) {
            return NULL;
        }
        m = meta_alloc();
        m->pc = pc;
        m->next_pc = pc + len;
        m->kind = INS_RET_NEAR;
        return m;
    }

    /* FF /2: call r/m64. */
    if (opcode == 0xFF) {
        uint8_t modrm, mod, reg, rm;
        size_t p;
        InsnMeta *m;

        if (pos + 2 > len) {
            return NULL;
        }
        modrm = bytes[pos + 1];
        mod = (modrm >> 6) & 3;
        reg = (modrm >> 3) & 7;
        rm = modrm & 7;
        if (reg != 2) {
            return NULL;
        }

        m = meta_alloc();
        m->pc = pc;
        m->next_pc = pc + len;
        m->modrm = modrm;
        m->rex = rex;

        if (mod == 3) {
            m->kind = INS_CALL_REG;
            return m;
        }

        m->kind = INS_CALL_MEM;
        p = pos + 2;
        if (rm == 4) {
            if (p + 1 > len) {
                return m; /* ea_valid stays false */
            }
            m->sib = bytes[p++];
            m->has_sib = 1;
        }
        if (mod == 0) {
            if ((m->has_sib && (m->sib & 7) == 5) || (!m->has_sib && rm == 5)) {
                if (p + 4 > len) {
                    return m;
                }
                memcpy(&m->disp, bytes + p, 4);
                p += 4;
                if (!m->has_sib) {
                    m->rip_relative = 1;
                }
            }
        } else if (mod == 1) {
            int8_t d8;
            if (p + 1 > len) {
                return m;
            }
            d8 = (int8_t) bytes[p++];
            m->disp = (int32_t) d8;
        } else { /* mod == 2 */
            if (p + 4 > len) {
                return m;
            }
            memcpy(&m->disp, bytes + p, 4);
            p += 4;
        }
        /* 32-bit address-size overrides and FS/GS-relative addressing are
         * left unresolved; the call is still reported without a target. */
        m->ea_valid = (!has_67 && !has_seg_override && p == len) ? 1 : 0;
        return m;
    }

    return NULL;
}

/* ------------------------------------------------------------------ */
/* Execution callbacks                                                */
/* ------------------------------------------------------------------ */

typedef struct {
    uint64_t ret_rip;
    uint64_t rsp;
    int64_t num;
    unsigned int vcpu;
} PendingSyscall;

static GPtrArray *pending_syscalls;

static void log_syscall(VcpuState *vs, unsigned int vcpu_index,
                        const InsnMeta *m)
{
    uint64_t rax = 0, r10 = 0, rdx = 0, r8 = 0, r9 = 0, rsp = 0;
    uint64_t args[8];
    unsigned int nargs = 4;
    unsigned int i;
    GString *argjson;
    PendingSyscall *p;
    int64_t t;

    if (!in_user_mode(vs)) {
        return;
    }
    if (!read_gpr(vs, REG_RAX, &rax)) {
        return;
    }
    read_gpr(vs, REG_R10, &r10);
    read_gpr(vs, REG_RDX, &rdx);
    read_gpr(vs, REG_R8, &r8);
    read_gpr(vs, REG_R9, &r9);
    read_gpr(vs, REG_RSP, &rsp);

    args[0] = r10;
    args[1] = rdx;
    args[2] = r8;
    args[3] = r9;
    if (cfg.stack_args && rsp != 0) {
        for (i = 0; i < 4; i++) {
            uint64_t value = 0;
            /* [rsp] is the return address, [rsp+8..+0x28] is the shadow
             * space, so stack arguments start at [rsp+0x28]. */
            if (!read_mem_u64(vs, rsp + 0x28 + (uint64_t) i * 8, &value)) {
                break;
            }
            args[nargs++] = value;
        }
    }

    argjson = g_string_new("[");
    for (i = 0; i < nargs; i++) {
        if (i > 0) {
            g_string_append_c(argjson, ',');
        }
        g_string_append_printf(argjson, "\"0x%" PRIx64 "\"", args[i]);
    }
    g_string_append_c(argjson, ']');

    t = now_us();
    emit_event(EV_SYSCALL,
               "\"ev\":\"syscall\",\"t\":%" PRId64 ",\"vcpu\":%u,"
               "\"pc\":\"0x%" PRIx64 "\",\"num\":%" PRId64 ","
               "\"args\":%s",
               t, vcpu_index, m->pc, (int64_t) rax, argjson->str);
    g_string_free(argjson, TRUE);

    /* Remember the call so that the matching sysret can be labelled with
     * its syscall number even across context switches. */
    p = g_new0(PendingSyscall, 1);
    p->ret_rip = m->next_pc;
    p->rsp = rsp;
    p->num = (int64_t) rax;
    p->vcpu = vcpu_index;
    g_mutex_lock(&log_lock);
    g_ptr_array_add(pending_syscalls, p);
    if (pending_syscalls->len > WT_MAX_PENDING) {
        g_ptr_array_remove_index(pending_syscalls, 0);
    }
    g_mutex_unlock(&log_lock);
}

static void log_sysret(VcpuState *vs, unsigned int vcpu_index,
                       const InsnMeta *m)
{
    uint64_t rax = 0, rcx = 0, rsp = 0, cs = 0;
    int64_t num = -1;
    int i;
    int64_t t;

    /* sysret executes in ring 0; ignore a faulting ring-3 attempt. */
    if (vs->cs && read_reg_u64(vs, vs->cs, &cs) && (cs & 3) != 0) {
        return;
    }
    if (!read_gpr(vs, REG_RAX, &rax)) {
        return;
    }
    read_gpr(vs, REG_RCX, &rcx);
    read_gpr(vs, REG_RSP, &rsp);

    g_mutex_lock(&log_lock);
    for (i = (int) pending_syscalls->len - 1; i >= 0; i--) {
        PendingSyscall *p = g_ptr_array_index(pending_syscalls, i);
        if (p->ret_rip == rcx && p->rsp == rsp) {
            num = p->num;
            g_ptr_array_remove_index(pending_syscalls, i);
            break;
        }
    }
    if (num < 0) {
        for (i = (int) pending_syscalls->len - 1; i >= 0; i--) {
            PendingSyscall *p = g_ptr_array_index(pending_syscalls, i);
            if (p->ret_rip == rcx) {
                num = p->num;
                g_ptr_array_remove_index(pending_syscalls, i);
                break;
            }
        }
    }
    g_mutex_unlock(&log_lock);

    t = now_us();
    emit_event(EV_SYSRET,
               "\"ev\":\"sysret\",\"t\":%" PRId64 ",\"vcpu\":%u,"
               "\"pc\":\"0x%" PRIx64 "\",\"num\":%" PRId64 ","
               "\"ret\":%" PRId64,
               t, vcpu_index, rcx, num, (int64_t) rax);
    (void) m;
}

/* Compute the effective address of a call-through-memory operand. Only the
 * common 64-bit addressing forms without FS/GS or 32-bit overrides are
 * accepted; everything else returns false and yields a target-less event. */
static bool compute_ea(VcpuState *vs, const InsnMeta *m, uint64_t *out)
{
    int mod = (m->modrm >> 6) & 3;
    int rm = m->modrm & 7;
    int rex_b = (m->rex & 1) ? 1 : 0;
    int rex_x = (m->rex & 2) ? 1 : 0;
    int base = -1;
    int index = -1;
    int scale = 1;
    bool have_base = true;
    uint64_t ea = (uint64_t) (int64_t) m->disp;
    uint64_t value;

    if (m->rip_relative) {
        *out = m->next_pc + ea;
        return true;
    }
    if (m->has_sib) {
        int sib_index = ((m->sib >> 3) & 7) | (rex_x << 3);
        scale = 1 << ((m->sib >> 6) & 3);
        if (sib_index != 4) {
            index = sib_index;
        }
        if ((m->sib & 7) == 5 && mod == 0) {
            have_base = false;
        } else {
            base = (m->sib & 7) | (rex_b << 3);
        }
    } else {
        base = rm | (rex_b << 3);
    }

    if (index >= 0) {
        if (!read_gpr(vs, (unsigned int) index, &value)) {
            return false;
        }
        ea += value * (uint64_t) scale;
    }
    if (have_base) {
        if (!read_gpr(vs, (unsigned int) base, &value)) {
            return false;
        }
        ea += value;
    }
    *out = ea;
    return true;
}

static void log_call(unsigned int vcpu_index, VcpuState *vs,
                     const InsnMeta *m)
{
    uint64_t target = 0;
    bool have_target = false;
    const char *kind = "unknown";
    int64_t t;

    switch (m->kind) {
    case INS_CALL_DIRECT:
        target = m->direct_target;
        have_target = true;
        kind = "direct";
        break;
    case INS_CALL_REG: {
        unsigned int reg = (m->modrm & 7) | ((m->rex & 1) ? 8 : 0);
        have_target = read_gpr(vs, reg, &target);
        kind = "reg";
        break;
    }
    case INS_CALL_MEM: {
        uint64_t ea = 0;
        if (m->ea_valid && compute_ea(vs, m, &ea)) {
            have_target = read_mem_u64(vs, ea, &target);
        }
        kind = "mem";
        break;
    }
    default:
        return;
    }

    t = now_us();
    if (have_target) {
        emit_event(EV_CALL,
                   "\"ev\":\"call\",\"t\":%" PRId64 ",\"vcpu\":%u,"
                   "\"pc\":\"0x%" PRIx64 "\",\"kind\":\"%s\","
                   "\"target\":\"0x%" PRIx64 "\"",
                   t, vcpu_index, m->pc, kind, target);
    } else {
        emit_event(EV_CALL,
                   "\"ev\":\"call\",\"t\":%" PRId64 ",\"vcpu\":%u,"
                   "\"pc\":\"0x%" PRIx64 "\",\"kind\":\"%s\","
                   "\"target\":null",
                   t, vcpu_index, m->pc, kind);
    }
}

static void log_ret(unsigned int vcpu_index, VcpuState *vs,
                    const InsnMeta *m)
{
    uint64_t rsp = 0, target = 0;
    bool have_target = false;
    int64_t t;

    if (read_gpr(vs, REG_RSP, &rsp)) {
        have_target = read_mem_u64(vs, rsp, &target);
    }
    t = now_us();
    if (have_target) {
        emit_event(EV_RET,
                   "\"ev\":\"ret\",\"t\":%" PRId64 ",\"vcpu\":%u,"
                   "\"pc\":\"0x%" PRIx64 "\",\"target\":\"0x%" PRIx64 "\"",
                   t, vcpu_index, m->pc, target);
    } else {
        emit_event(EV_RET,
                   "\"ev\":\"ret\",\"t\":%" PRId64 ",\"vcpu\":%u,"
                   "\"pc\":\"0x%" PRIx64 "\",\"target\":null",
                   t, vcpu_index, m->pc);
    }
}

static void on_insn_exec(unsigned int vcpu_index, void *userdata)
{
    const InsnMeta *m = userdata;
    VcpuState *vs = get_vcpu(vcpu_index);

    if (!vs || !m) {
        return;
    }
    switch (m->kind) {
    case INS_SYSCALL:
        log_syscall(vs, vcpu_index, m);
        break;
    case INS_SYSRET:
        log_sysret(vs, vcpu_index, m);
        break;
    case INS_CALL_DIRECT:
    case INS_CALL_REG:
    case INS_CALL_MEM:
        log_call(vcpu_index, vs, m);
        break;
    case INS_RET_NEAR:
        log_ret(vcpu_index, vs, m);
        break;
    default:
        break;
    }
}

/* ------------------------------------------------------------------ */
/* QEMU plugin lifecycle                                              */
/* ------------------------------------------------------------------ */

static void vcpu_init_cb(qemu_plugin_id_t id, unsigned int vcpu_index)
{
    VcpuState *vs;
    GArray *regs;
    unsigned int i;
    int r;

    (void) id;
    if (vcpu_index >= vcpu_states_len) {
        return;
    }
    vs = vcpu_states[vcpu_index];
    if (!vs) {
        vs = g_new0(VcpuState, 1);
        vs->scratch = g_byte_array_new();
        vs->membuf = g_byte_array_new();
        vcpu_states[vcpu_index] = vs;
    }
    memset(vs->gpr, 0, sizeof(vs->gpr));
    vs->cs = NULL;

    regs = qemu_plugin_get_registers();
    if (!regs) {
        return;
    }
    for (i = 0; i < regs->len; i++) {
        qemu_plugin_reg_descriptor *desc =
            &g_array_index(regs, qemu_plugin_reg_descriptor, i);
        if (g_strcmp0(desc->name, "cs") == 0) {
            vs->cs = desc->handle;
            continue;
        }
        for (r = 0; r < REG_COUNT; r++) {
            if (g_strcmp0(desc->name, gpr_names[r]) == 0) {
                vs->gpr[r] = desc->handle;
                break;
            }
        }
    }
    g_array_free(regs, TRUE);
}

static void vcpu_tb_trans(qemu_plugin_id_t id, struct qemu_plugin_tb *tb)
{
    size_t n_insns = qemu_plugin_tb_n_insns(tb);
    size_t i;

    (void) id;
    if (!cfg.syscalls && !cfg.calls) {
        return;
    }
    for (i = 0; i < n_insns; i++) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        uint8_t buf[16];
        size_t insn_size;
        InsnMeta *meta;

        if (!insn) {
            continue;
        }
        insn_size = qemu_plugin_insn_size(insn);
        if (insn_size < 2 || insn_size > 15) {
            continue;
        }
        if (qemu_plugin_insn_data(insn, buf, insn_size) != insn_size) {
            continue;
        }
        meta = decode_insn(buf, insn_size, qemu_plugin_insn_vaddr(insn));
        if (!meta) {
            continue;
        }
        qemu_plugin_register_vcpu_insn_exec_cb(
            insn, on_insn_exec, QEMU_PLUGIN_CB_R_REGS, meta);
    }
}

static void flush_cb(qemu_plugin_id_t id)
{
    (void) id;
    g_mutex_lock(&log_lock);
    g_ptr_array_set_size(all_meta, 0);
    g_mutex_unlock(&log_lock);
}

static void atexit_cb(qemu_plugin_id_t id, void *userdata)
{
    unsigned int i;

    (void) id;
    (void) userdata;
    emit_event(EV_OTHER,
               "\"ev\":\"summary\",\"host_time_us\":%" PRId64 ","
               "\"syscalls\":%" PRIu64 ",\"sysrets\":%" PRIu64 ","
               "\"calls\":%" PRIu64 ",\"rets\":%" PRIu64 ","
               "\"pending_syscalls\":%u",
               now_us(), count_syscalls, count_sysrets, count_calls,
               count_rets, pending_syscalls ? pending_syscalls->len : 0);

    g_mutex_lock(&log_lock);
    if (all_meta) {
        g_ptr_array_free(all_meta, TRUE);
        all_meta = NULL;
    }
    g_mutex_unlock(&log_lock);
    if (pending_syscalls) {
        g_ptr_array_free(pending_syscalls, TRUE);
        pending_syscalls = NULL;
    }
    for (i = 0; i < vcpu_states_len; i++) {
        VcpuState *vs = vcpu_states[i];
        if (!vs) {
            continue;
        }
        if (vs->scratch) {
            g_byte_array_free(vs->scratch, TRUE);
        }
        if (vs->membuf) {
            g_byte_array_free(vs->membuf, TRUE);
        }
        g_free(vs);
        vcpu_states[i] = NULL;
    }
    g_free(vcpu_states);
    vcpu_states = NULL;
    vcpu_states_len = 0;
}

static bool parse_bool_arg(const char *opt)
{
    g_auto(GStrv) tokens = g_strsplit(opt, "=", 2);
    bool value = false;

    if (!tokens || !tokens[0] || !tokens[1]) {
        fprintf(stderr, "qemu-wintrace: option needs name=value: %s\n", opt);
        return false;
    }
    if (!qemu_plugin_bool_parse(tokens[0], tokens[1], &value)) {
        fprintf(stderr, "qemu-wintrace: invalid boolean: %s\n", opt);
        return false;
    }
    if (g_strcmp0(tokens[0], "syscalls") == 0) {
        cfg.syscalls = value;
    } else if (g_strcmp0(tokens[0], "calls") == 0) {
        cfg.calls = value;
    } else if (g_strcmp0(tokens[0], "stack_args") == 0) {
        cfg.stack_args = value;
    } else {
        fprintf(stderr, "qemu-wintrace: unknown option: %s\n", tokens[0]);
        return false;
    }
    return true;
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id,
                                           const qemu_info_t *info,
                                           int argc, char **argv)
{
    int i;
    int max_vcpus = 1;
    const char *target = "unknown";

    if (!info || !info->system_emulation) {
        fprintf(stderr, "qemu-wintrace: full-system emulation is required\n");
        return -1;
    }
    if (info->target_name) {
        target = info->target_name;
    }
    if (g_str_has_prefix(target, "x86_64") == false) {
        fprintf(stderr, "qemu-wintrace: only x86_64 guests are supported, "
                        "got %s\n", target);
        return -1;
    }
    if (info->system.max_vcpus > 0) {
        max_vcpus = info->system.max_vcpus;
    }

    for (i = 0; i < argc; i++) {
        if (!parse_bool_arg(argv[i])) {
            return -1;
        }
    }
    if (!cfg.syscalls && !cfg.calls) {
        fprintf(stderr,
                "qemu-wintrace: syscalls=off and calls=off record nothing\n");
        return -1;
    }

    g_mutex_init(&log_lock);
    all_meta = g_ptr_array_new_with_free_func(g_free);
    pending_syscalls = g_ptr_array_new_with_free_func(g_free);
    vcpu_states_len = (unsigned int) max_vcpus + 1;
    vcpu_states = g_new0(VcpuState *, vcpu_states_len);

    qemu_plugin_register_vcpu_init_cb(id, vcpu_init_cb);
    qemu_plugin_register_vcpu_tb_trans_cb(id, vcpu_tb_trans);
    qemu_plugin_register_flush_cb(id, flush_cb);
    qemu_plugin_register_atexit_cb(id, atexit_cb, NULL);

    emit_event(EV_OTHER,
               "\"ev\":\"hello\",\"plugin\":\"" WT_PLUGIN_NAME "\","
               "\"plugin_version\":\"" WT_PLUGIN_VERSION "\","
               "\"api\":%d,\"target\":\"%s\",\"vcpus\":%d,"
               "\"syscalls\":%s,\"calls\":%s,\"stack_args\":%s,"
               "\"host_time_us\":%" PRId64,
               QEMU_PLUGIN_VERSION, target, max_vcpus,
               cfg.syscalls ? "true" : "false",
               cfg.calls ? "true" : "false",
               cfg.stack_args ? "true" : "false", now_us());
    return 0;
}
