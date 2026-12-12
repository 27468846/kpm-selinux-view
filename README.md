# selinux-view

KernelPatch 内核模块（`.kpm`），把**指定 uid** 对 selinuxfs 的几次 `openat` 重定向到一份可读镜像。

解决的现象：root 隐藏方案（SukiSU 的「隐藏 SELinux 修改」之类）把 selinuxfs 从目标应用视野里摘掉，于是检测器的 SELinux oracle 拿不到任何证据，只能报 `INCONCLUSIVE / ACCESS_UNAVAILABLE`，`candidateProducts=[]`、`product=UNKNOWN`。

## 为什么不是「伪造」

模块不写任何假值。镜像里的内容由 `prep.sh` 从当前系统**真实文件**抄出来（enforce、policyvers、checkreqprot、status，可选完整 policy）。检测器读到的就是这台机器真实的状态，只是换了一条它读得到的路径。

所以：

- 策略没被改 → 检测器自己判 PASS，不需要骗；
- 策略真被改过 → 它也照样能判出来，模块不负责掩盖。

想靠这个模块「洗白」是无效的，它只解决「读不到」，不解决「读到了不好看」。

## 重定向表

| 原路径 | 长度 | 镜像文件 |
|---|---|---|
| `/sys/fs/selinux/enforce` | 22 | `$dir/.sv0` |
| `/sys/fs/selinux/policyvers` | 25 | `$dir/.sv1` |
| `/sys/fs/selinux/checkreqprot` | 27 | `$dir/.sv2` |
| `/sys/fs/selinux/status` | 21 | `$dir/.sv3` |
| `/sys/fs/selinux/policy` | 21 | `$dir/.sv4`（可选，几 MB） |

实现方式：`fp_hook_syscalln` 挂 `openat(56)` 与 `openat2(437)`，命中上述路径且 `current_uid() == uid` 时，用 `compat_copy_to_user` 把调用方缓冲区里的路径串**原地改写**成镜像路径。

**原地改写的前提是镜像路径不能比原串长**，所以 `dir` 必须短：默认 `/data/local/tmp`（`/data/local/tmp/.sv0` 共 19 字节，五条都塞得下）。给一个长路径（比如 `/data/user/0/<pkg>/files`）时，超长的条目会被自动禁用而不是越界写。

## 安装

```sh
# 1. 准备镜像（root shell 直接跑，不用 su -c）
sh prep.sh /data/local/tmp
# 需要完整策略时：sh prep.sh /data/local/tmp full

# 2. 查目标应用 uid
stat -c %u /data/data/<包名>

# 3. 加载
ksud kpm load /data/adb/kpm/selinux-view.kpm "uid=10123 dir=/data/local/tmp"

# 4. 回读
ksud kpm control selinux-view ""
# -> on uid=10123 dir=/data/local/tmp hook=2 hit=[0,0,0,0,0]
```

`hit` 数组顺序：`enforce / policyvers / checkreqprot / status / policy`。跑一遍检测器后哪一位涨了，就说明它确实读了那一条——这是判断「它到底看什么」最直接的证据。

## 运行期参数

| 参数 | 作用 |
|---|---|
| `uid=10123` | 生效的目标 uid，缺省不生效（模块等于空转） |
| `dir=/data/local/tmp` | 镜像目录，越短越好 |
| `on` / `off` | 暂停 / 恢复重定向（不卸载 hook） |
| `verbose=1` | 每次重定向写 dmesg（排错用，平时别开） |

## 边界

- **只覆盖这五条路径**。检测器若改读 `/proc/self/attr/current`、`/proc/<pid>/attr/*`、或直接 `selinux_check_access`，模块管不到。
- **不解除任何 SELinux 限制**。它把读操作导到一份普通文件，原路径该 deny 还是 deny。
- **看 hook 顺序**。若 root 隐藏方案在 `openat` 上也挂了 hook 且先于本模块短路返回，本模块的 before 根本进不来，重定向不会发生。`hit` 全 0 就是这种情况的典型表现。
- **镜像会过期**。`enforce` 从 1 切到 0、或 OTA 换策略后要重跑 `prep.sh`。
- **`/data/local/tmp` 的可读性**：`0771` 目录 + `0644` 文件，普通应用通常可读；若目标应用所在域被 SELinux 挡在 `shell_data_file` 外，重定向后仍会 EACCES，此时换一个该应用可读的短目录（`dir=` 参数）。
- 只对**一个 uid** 生效，不影响系统其它进程。

## 编译

```sh
git clone --depth=1 https://github.com/bmax121/KernelPatch
export KP_DIR=$PWD/KernelPatch
export TARGET_COMPILE=aarch64-linux-gnu-
make
# 产物 selinux-view.kpm（ELF64 ET_REL / AArch64）
```

`.kpm` 必须保持 ET_REL，不能 `objcopy -O binary`。

## License

GPL-2.0
