# selinux-view

KernelPatch 内核模块（`.kpm`），把 selinuxfs 的几次 `openat` 重定向到一份可读镜像。

解决的现象：root 隐藏方案（SukiSU 的「隐藏 SELinux 修改」之类）把 selinuxfs 从应用视野里摘掉，于是检测器的 SELinux oracle 拿不到证据，只能报 `INCONCLUSIVE / ACCESS_UNAVAILABLE`，`candidateProducts=[]`、`product=UNKNOWN`。

## 为什么不是「伪造」

模块不写任何假值。镜像内容由 `prep.sh` 从当前系统**真实文件**抄出来。检测器读到的就是这台机器真实的状态，只是换了一条它读得到的路径。

- 策略没改 → 检测器自己判 PASS；
- 策略真改过 → 它也照样能判出来，模块不负责掩盖。

## 生效范围（1.1.0）

缺省就生效，**不用写 uid**：

- 默认 `uid=all`，匹配**所有应用进程**（`current_uid() >= 10000`）；system_server(1000)、root(0)、shell(2000) 一律不碰。
- 也可以收窄：`uid=10123` 或 `uid=10123,10188`（最多 8 个）。
- 只劫持**只读打开**：带 `O_WRONLY` / `O_RDWR` 的（比如改 `enforce`）完全放过，不会把写操作导到普通文件上。
- 多用户下的应用 uid（`1000000+`）同样命中，因为判断的是 uid 本身 ≥ 10000。

## 重定向表

| 原路径 | 长度 | 镜像文件 |
|---|---|---|
| `/sys/fs/selinux/enforce` | 22 | `$dir/.sv0` |
| `/sys/fs/selinux/policyvers` | 25 | `$dir/.sv1` |
| `/sys/fs/selinux/checkreqprot` | 27 | `$dir/.sv2` |
| `/sys/fs/selinux/status` | 21 | `$dir/.sv3` |
| `/sys/fs/selinux/policy` | 21 | `$dir/.sv4`（可选，几 MB） |

实现：`fp_hook_syscalln` 挂 `openat(56)` 与 `openat2(437)`，先比 15 字节前缀 `/sys/fs/selinux/` 快筛，命中后用 `compat_copy_to_user` 把调用方缓冲区里的路径串**原地改写**成镜像路径。

原地改写要求镜像路径不短于原串，所以 `dir` 必须短：默认 `/data/local/tmp`（`/data/local/tmp/.sv0` 共 19 字节，五条都塞得下）。长路径会让超长的条目自动禁用，不会越界写。

## 安装

```sh
# 1. 准备镜像（root shell 直接跑，不用 su -c）
sh prep.sh /data/local/tmp
# 需要完整策略时：sh prep.sh /data/local/tmp full

# 2. 加载，不传参数就是全部应用
ksud kpm load /data/adb/kpm/selinux-view.kpm

# 3. 回读
ksud kpm control selinux-view ""
# -> on uid=all(app) dir=/data/local/tmp hook=2 hit=[0,0,0,0,0]
```

`hit` 数组顺序：`enforce / policyvers / checkreqprot / status / policy`。哪一位涨了，就说明检测器真读了那一条。

## 运行期参数

| 参数 | 作用 |
|---|---|
| （空） | 默认全部应用进程生效 |
| `uid=10123` / `uid=10123,10188` | 只对指定 uid 生效（覆盖默认 all） |
| `dir=/data/local/tmp` | 镜像目录，越短越好 |
| `on` / `off` | 暂停 / 恢复重定向（不卸载 hook） |
| `verbose=1` | 每次重定向写 dmesg（排错用） |

## 边界

- **只覆盖这五条路径**；`/proc/self/attr/current` 之类管不到。
- **不解除任何 SELinux 限制**，原路径该 deny 还是 deny。
- **可能影响其它应用**：默认全应用生效，任何应用读这五条路径都会拿到镜像内容。镜子是真实值，但前提是 `prep.sh` 跑过且没过期；若不想全局生效，用 `uid=` 收窄。
- **镜像会过期**：`enforce` 切换、OTA 换策略后重跑 `prep.sh`。
- **hook 顺序**：若上游隐藏方案在 `openat` 上也挂了 hook 且先短路返回，本模块进不来，`hit` 全 0 就是该现象。
- 写打开不劫持，`setenforce 0` 这类操作不受影响。

## 编译

```sh
git clone --depth=1 https://github.com/bmax121/KernelPatch
export KP_DIR=$PWD/KernelPatch
export TARGET_COMPILE=aarch64-linux-gnu-
make
# 产物 selinux-view.kpm（ELF64 ET_REL / AArch64）
```

## License

GPL-2.0
