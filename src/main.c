/*
 * selinux-view.kpm v1.0.0
 *
 * 把指定 uid 对 selinuxfs 的几次 openat 重定向到一份可读镜像，
 * 让「读不到」变成「读到真实值」。不改 SELinux 策略，不伪造内容。
 *
 * 构建：make KP_DIR=/path/to/KernelPatch TARGET_COMPILE=aarch64-linux-gnu-
 */

#include <compiler.h>
#include <kpmodule.h>
#include <hook.h>
#include <syscall.h>
#include <kputils.h>
#include <linux/printk.h>
#include <uapi/asm-generic/unistd.h>

KPM_NAME("selinux-view");
KPM_VERSION("1.0.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("Doubao");
KPM_DESCRIPTION("redirect selinuxfs opens of one uid to a readable mirror dir");

#ifndef __NR_openat2
#define __NR_openat2 437
#endif

#define DIR_MAX   72
#define PATH_MAX_ 192
#define ENTR_N    5

#define likely(x)   __builtin_expect(!!(x), 1)
#define unlikely(x) __builtin_expect(!!(x), 0)

/* 只认这五条，长度写死，避免 memcmp 时算 strlen */
static const char *const src_path[ENTR_N] = {
    "/sys/fs/selinux/enforce",
    "/sys/fs/selinux/policyvers",
    "/sys/fs/selinux/checkreqprot",
    "/sys/fs/selinux/status",
    "/sys/fs/selinux/policy",
};

static const unsigned short src_len[ENTR_N] = { 22, 25, 27, 21, 21 };

static const char *const mir_name[ENTR_N] = { ".sv0", ".sv1", ".sv2", ".sv3", ".sv4" };

static char g_dir[DIR_MAX] = "/data/local/tmp";
static uid_t g_uid = (uid_t)-1;
static int g_enabled = 1;
static int g_verbose;
static int g_hooked;
static int g_ready[ENTR_N];
static unsigned long g_hits[ENTR_N];

/* ---------------- 字符串工具（不依赖 libc） ---------------- */

static int scopy(char *d, const char *s, int cap)
{
    int n = 0;

    while (s[n] && n < cap - 1) {
        d[n] = s[n];
        n++;
    }
    d[n] = 0;
    return n;
}

/* ---------------- 目标路径 ---------------- */

/* dir + "/" + name，返回长度；超长或超预算返回 -1 */
static int build_target(char *out, int cap, int idx, int src_n)
{
    int n = 0, i;

    n = scopy(out, g_dir, cap);
    if (n <= 0)
        return -1;
    if (out[n - 1] != '/') {
        if (n >= cap - 1)
            return -1;
        out[n++] = '/';
    }
    for (i = 0; mir_name[idx][i]; i++) {
        if (n >= cap - 1)
            return -1;
        out[n++] = mir_name[idx][i];
    }
    out[n] = 0;
    /* 原地覆盖，必须比原串短或等长，才能保证不越界 */
    if (n > src_n)
        return -1;
    return n;
}

static void recalc(void)
{
    char t[PATH_MAX_];
    int i;

    for (i = 0; i < ENTR_N; i++)
        g_ready[i] = (build_target(t, sizeof(t), i, src_len[i]) > 0);
}

/* ---------------- hook ---------------- */

static void before_openat(hook_fargs4_t *args, void *udata)
{
    const char __user *up;
    char kbuf[PATH_MAX_];
    char tgt[PATH_MAX_];
    long n;
    int i, tl;

    (void)udata;

    if (unlikely(!g_enabled))
        return;
    if (unlikely(g_uid == (uid_t)-1))
        return;
    if (current_uid() != g_uid)
        return;

    up = (const char __user *)syscall_argn(args, 1);
    if (!up)
        return;

    n = compat_strncpy_from_user(kbuf, up, sizeof(kbuf) - 1);
    if (n <= 0)
        return;
    kbuf[n] = 0;

    for (i = 0; i < ENTR_N; i++) {
        if ((int)n != (int)src_len[i] || !g_ready[i])
            continue;
        if (kbuf[0] != src_path[i][0] || kbuf[1] != src_path[i][1])
            continue;
        {
            int k, same = 1;

            for (k = 2; k < (int)src_len[i]; k++) {
                if (kbuf[k] != src_path[i][k]) {
                    same = 0;
                    break;
                }
            }
            if (!same)
                continue;
        }

        tl = build_target(tgt, sizeof(tgt), i, (int)n);
        if (tl < 0)
            continue;
        if (compat_copy_to_user((void __user *)up, tgt, tl + 1))
            continue;
        g_hits[i]++;
        if (g_verbose)
            pr_info("selinux-view: %s -> %s\n", src_path[i], tgt);
        return;
    }
}

static int hook_openat(unsigned long nr, int narg)
{
    hook_err_t err;

    err = fp_hook_syscalln((int)nr, narg, (void *)before_openat, 0, 0);
    if (err) {
        if (g_verbose)
            pr_err("selinux-view: hook nr=%lu failed: %d\n", nr, err);
        return -1;
    }
    g_hooked++;
    return 0;
}

static void unhook_all(void)
{
    if (g_hooked > 0) {
        fp_unhook_syscalln(56, (void *)before_openat, 0);
        g_hooked--;
    }
    if (g_hooked > 0) {
        fp_unhook_syscalln(__NR_openat2, (void *)before_openat, 0);
        g_hooked--;
    }
    g_hooked = 0;
}

static void hook_all(void)
{
    g_hooked = 0;
    hook_openat(56, 4);
    hook_openat(__NR_openat2, 4);
}

/* ---------------- 参数 ---------------- */

static int parse_uid(const char *s, uid_t *out)
{
    unsigned long v = 0;
    int digits = 0;

    while (*s == ' ')
        s++;
    while (*s >= '0' && *s <= '9') {
        v = v * 10 + (unsigned long)(*s - '0');
        if (v > 9999999UL)
            return 0;
        s++;
        digits = 1;
    }
    if (!digits)
        return 0;
    *out = (uid_t)v;
    return 1;
}

/* 支持 uid=10123 dir=/data/local/tmp verbose=1 on off 混排 */
static void parse_args(const char *args)
{
    const char *p = args;

    while (p && *p) {
        while (*p == ' ' || *p == ',')
            p++;
        if (!*p)
            break;

        if (p[0] == 'u' && p[1] == 'i' && p[2] == 'd' && p[3] == '=') {
            uid_t u;

            if (parse_uid(p + 4, &u))
                g_uid = u;
            else
                g_uid = (uid_t)-1;
            while (*p && *p != ' ')
                p++;
        } else if (p[0] == 'd' && p[1] == 'i' && p[2] == 'r' && p[3] == '=') {
            int n = 0;

            p += 4;
            while (*p && *p != ' ' && n < DIR_MAX - 1)
                g_dir[n++] = *p++;
            g_dir[n] = 0;
            recalc();
        } else if (p[0] == 'v') {
            p += 4; /* verbose= */
            g_verbose = (*p == '1');
            while (*p && *p != ' ')
                p++;
        } else if (p[0] == 'o' && p[1] == 'n') {
            g_enabled = 1;
            while (*p && *p != ' ')
                p++;
        } else if (p[0] == 'o' && p[1] == 'f' && p[2] == 'f') {
            g_enabled = 0;
            while (*p && *p != ' ')
                p++;
        } else {
            while (*p && *p != ' ')
                p++;
        }
    }
}

/* ---------------- 状态串 ---------------- */

static int ap_str(char *b, int off, const char *s)
{
    while (*s)
        b[off++] = *s++;
    return off;
}

static int ap_num(char *b, int off, unsigned long v)
{
    char t[20];
    int k = 0, d = 1;

    if (v == 0) {
        b[off++] = '0';
        return off;
    }
    while (v / (unsigned long)d >= 10)
        d *= 10;
    while (d) {
        t[k++] = (char)('0' + (int)((v / (unsigned long)d) % 10));
        d /= 10;
    }
    for (k = 0; t[k]; k++)
        b[off++] = t[k];
    return off;
}

/* ---------------- 生命周期 ---------------- */

static long sv_init(const char *args, const char *event, void *__user reserved)
{
    (void)reserved;

    g_hooked = 0;
    g_enabled = 1;
    g_uid = (uid_t)-1;
    recalc();

    if (args && args[0])
        parse_args(args);

    hook_all();

    if (g_verbose)
        pr_info("selinux-view: v1.0.0 hooked=%d uid=%d dir=%s event=%s\n",
                g_hooked, (int)g_uid, g_dir, event ? event : "?");
    return 0;
}

static long sv_exit(void *__user reserved)
{
    (void)reserved;
    unhook_all();
    return 0;
}

static long sv_ctl0(const char *args, char *__user out_msg, int outlen)
{
    char buf[192];
    int off = 0, i;

    if (args && args[0])
        parse_args(args);

    off = ap_str(buf, off, g_enabled ? "on uid=" : "off uid=");
    if (g_uid == (uid_t)-1)
        off = ap_str(buf, off, "none");
    else
        off = ap_num(buf, off, (unsigned long)g_uid);
    off = ap_str(buf, off, " dir=");
    off = ap_str(buf, off, g_dir);
    off = ap_str(buf, off, " hook=");
    off = ap_num(buf, off, (unsigned long)g_hooked);
    off = ap_str(buf, off, " hit=[");
    for (i = 0; i < ENTR_N; i++) {
        off = ap_num(buf, off, g_hits[i]);
        if (i != ENTR_N - 1)
            buf[off++] = ',';
    }
    off = ap_str(buf, off, "]");
    if (!g_enabled)
        off = ap_str(buf, off, " paused");

    if (out_msg && outlen > 0)
        compat_copy_to_user(out_msg, buf, off + 1);
    if (g_verbose)
        pr_info("selinux-view: %s\n", buf);
    return 0;
}

KPM_INIT(sv_init);
KPM_CTL0(sv_ctl0);
KPM_EXIT(sv_exit);
