/*
 * selinux-view.kpm v1.2.0
 *
 * 把 selinuxfs 的几次 openat 重定向到一份可读镜像：
 * 「读不到」变成「读到真实值」。不改策略，不伪造内容。
 *
 * 1.1.0 起支持 uid=all（全部应用进程，uid >= 10000）与 uid=a,b,c 列表，
 * 并且只处理只读打开、先比 15 字节前缀再比全长，尽量压低热路径开销。
 * 1.2.0 起模块自己在 init 里抄镜像（kallsyms 取 filp_open/kernel_read/
 * kernel_write），不再需要外部 prep.sh。
 *
 * 构建：make KP_DIR=/path/to/KernelPatch TARGET_COMPILE=aarch64-linux-gnu-
 */

#include <compiler.h>
#include <kpmodule.h>
#include <hook.h>
#include <syscall.h>
#include <kputils.h>
#include <kallsyms.h>
#include <linux/printk.h>
#include <uapi/asm-generic/unistd.h>

KPM_NAME("selinux-view");
KPM_VERSION("1.2.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("Doubao");
KPM_DESCRIPTION("redirect selinuxfs opens to a self-refreshed readable mirror");

#ifndef __NR_openat2
#define __NR_openat2 437
#endif

#define DIR_MAX    72
#define PATH_MAX_  192
#define PEEK_MAX   32   /* 最长目标路径 27 字节，32 足够一次比完 */
#define ENTR_N     5
#define MAX_UID    8
#define APP_UID_MIN 10000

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

/* 前缀快筛：/sys/fs/selinux/ 共 15 字节 */
static const char pref[] = "/sys/fs/selinux/";
#define PREF_LEN 15

static char g_dir[DIR_MAX] = "/data/local/tmp";
static uid_t g_uid[MAX_UID];
static int g_nuid;
static int g_all;
static int g_enabled = 1;
static int g_verbose;
static int g_hooked;
static int g_mirror;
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

static int same_head(const char *a, const char *b, int n)
{
    int i;

    for (i = 0; i < n; i++) {
        if (a[i] != b[i])
            return 0;
    }
    return 1;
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

/* ---------------- 镜像自抄（kallsyms 取 VFS 符号） ----------------
 * KPM 只能引用固定白名单符号，filp_open / kernel_read / kernel_write
 * 不在白名单里，但提供 kallsyms_lookup_name，运行期解析后按函数指针调用。
 */

#define O_WRONLY_   00000001
#define O_CREAT_    00000100
#define O_TRUNC_    00001000


static void *(*kf_open)(const char *path, int flags, unsigned short mode);
static long (*kf_read)(void *file, void *buf, unsigned long count, long *pos);
static long (*kf_write)(void *file, const void *buf, unsigned long count, long *pos);
static void (*kf_fput)(void *file);

static int kf_ready(void)
{
    if (!kf_open) {
        kf_open = (void *)kallsyms_lookup_name ? (void *)kallsyms_lookup_name("filp_open") : 0;
        kf_read = (void *)kallsyms_lookup_name ? (void *)kallsyms_lookup_name("kernel_read") : 0;
        kf_write = (void *)kallsyms_lookup_name ? (void *)kallsyms_lookup_name("kernel_write") : 0;
        kf_fput = (void *)kallsyms_lookup_name ? (void *)kallsyms_lookup_name("fput") : 0;
    }
    return kf_open && kf_read && kf_write && kf_fput;
}

static int kf_is_err(void *p)
{
    return (unsigned long)p >= (unsigned long)-4095UL;
}

static int read_file(const char *path, char *buf, int cap)
{
    void *f;
    long n, pos = 0;

    if (!kf_ready())
        return -1;
    f = kf_open(path, 0, 0);
    if (!f || kf_is_err(f))
        return -1;
    n = kf_read(f, buf, (unsigned long)cap, &pos);
    kf_fput(f);
    if (n <= 0 || n > (long)cap)
        return -1;
    return (int)n;
}

static int write_file(const char *path, const char *buf, int n)
{
    void *f;
    long w, pos = 0;

    if (!kf_ready())
        return -1;
    f = kf_open(path, O_WRONLY_ | O_CREAT_ | O_TRUNC_, 0644);
    if (!f || kf_is_err(f))
        return -1;
    w = kf_write(f, buf, (unsigned long)n, &pos);
    kf_fput(f);
    return (w == (long)n) ? 0 : -1;
}

/* 把四条小文件的当前真实值抄进镜像；policy 太大，留给外部手动放 */
static int refresh_mirror(void)
{
    char val[64];
    char path[PATH_MAX_];
    int i, n, ok = 0;

    recalc();
    for (i = 0; i < 4; i++) {
        n = read_file(src_path[i], val, sizeof(val) - 1);
        if (n <= 0)
            continue;
        val[n] = 0;
        if (build_target(path, sizeof(path), i, src_len[i]) <= 0)
            continue;
        if (write_file(path, val, n) == 0)
            ok++;
    }
    return ok;
}

/* ---------------- 门控 ---------------- */

static int in_list(uid_t u)
{
    int i;

    for (i = 0; i < g_nuid; i++) {
        if (g_uid[i] == u)
            return 1;
    }
    return 0;
}

/* uid=all 视为「所有应用进程」，系统 / root / shell 一律放过 */
static int match_uid(void)
{
    uid_t u;

    if (g_all) {
        u = current_uid();
        return u >= APP_UID_MIN;
    }
    if (!g_nuid)
        return 0;
    return in_list(current_uid());
}

/* ---------------- hook ---------------- */

static void before_openat(hook_fargs4_t *args, void *udata)
{
    const char __user *up;
    char kbuf[PEEK_MAX];
    char tgt[PATH_MAX_];
    long n;
    int i, tl, flags;

    (void)udata;

    if (unlikely(!g_enabled))
        return;
    if (!match_uid())
        return;

    up = (const char __user *)syscall_argn(args, 1);
    if (!up)
        return;

    /* 写打开的（如改 enforce）一律放过，绝不劫持 */
    flags = (int)syscall_argn(args, 2);
    if ((flags & 3) != 0)
        return;

    n = compat_strncpy_from_user(kbuf, up, PEEK_MAX - 1);
    if (n < PREF_LEN)
        return;

    if (!same_head(kbuf, pref, PREF_LEN))
        return;

    for (i = 0; i < ENTR_N; i++) {
        if ((int)n != (int)src_len[i] || !g_ready[i])
            continue;
        if (!same_head(kbuf, src_path[i], (int)src_len[i]))
            continue;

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

static int parse_uid(const char **ps, uid_t *out)
{
    const char *s = *ps;
    unsigned long v = 0;
    int digits = 0;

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
    *ps = s;
    return 1;
}

static void uid_add(uid_t u)
{
    if (g_nuid >= MAX_UID || in_list(u))
        return;
    g_uid[g_nuid++] = u;
}

/* uid=all | uid=10123 | uid=10123,10188 */
static void parse_uid_list(const char *p)
{
    g_nuid = 0;
    g_all = 0;

    if (p[0] == 'a' && p[1] == 'l' && p[2] == 'l') {
        g_all = 1;
        return;
    }
    while (*p && *p != ' ') {
        uid_t u;

        if (*p == ',') {
            p++;
            continue;
        }
        if (!parse_uid(&p, &u))
            break;
        uid_add(u);
    }
}

/* 支持 uid=... dir=... verbose=1 on off 混排 */
static void parse_args(const char *args)
{
    const char *p = args;

    while (p && *p) {
        while (*p == ' ' || *p == ',')
            p++;
        if (!*p)
            break;

        if (p[0] == 'u' && p[1] == 'i' && p[2] == 'd' && p[3] == '=') {
            p += 4;
            parse_uid_list(p);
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
    g_nuid = 0;
    /* 缺省即对全部应用进程生效，不用手写 uid */
    g_all = 1;
    recalc();

    if (args && args[0])
        parse_args(args);

    /* 装载即抄一份新鲜镜像，不用外部脚本 */
    g_mirror = refresh_mirror();

    hook_all();

    if (g_verbose)
        pr_info("selinux-view: v1.2.0 hooked=%d mirror=%d uid=%s dir=%s event=%s\n",
                g_hooked, g_mirror,
                g_all ? "all(app)" : (g_nuid ? "list" : "none"), g_dir,
                event ? event : "?");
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
    char buf[224];
    int off = 0, i;

    if (args && args[0]) {
        if (args[0] == 'r' && args[1] == 'e' && args[2] == 'f') {
            g_mirror = refresh_mirror();
        } else {
            parse_args(args);
        }
    }

    off = ap_str(buf, off, g_enabled ? "on uid=" : "off uid=");
    if (g_all) {
        off = ap_str(buf, off, "all(app)");
    } else if (!g_nuid) {
        off = ap_str(buf, off, "none");
    } else {
        for (i = 0; i < g_nuid; i++) {
            off = ap_num(buf, off, (unsigned long)g_uid[i]);
            if (i != g_nuid - 1)
                buf[off++] = ',';
        }
    }
    off = ap_str(buf, off, " dir=");
    off = ap_str(buf, off, g_dir);
    off = ap_str(buf, off, " hook=");
    off = ap_num(buf, off, (unsigned long)g_hooked);
    off = ap_str(buf, off, " mir=");
    off = ap_num(buf, off, (unsigned long)g_mirror);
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
