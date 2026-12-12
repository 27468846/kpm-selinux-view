# selinux-view

KernelPatch 内核模块（`.kpm`）：把 selinuxfs 的几次 `openat` 重定向到一份可读镜像，让检测器的 SELinux oracle 从 `INCONCLUSIVE / ACCESS_UNAVAILABLE` 变成可判定。

## 安装（1.2.0 起两步）

```sh
# 1. 把 selinux-view.kpm 放进 /data/adb/kpm/
# 2. 管理器 KPM 页点「加载」，或：
ksud kpm load /data/adb/kpm/selinux-view.kpm

# 回读
ksud kpm control selinux-view ""
# -> on uid=all(app) dir=/data/local/tmp hook=2 mir=4 hit=[0,0,0,0,0]
```

不用传 uid（缺省 `uid=all`），也不用跑外部脚本：模块在 init 里自己用 kallsyms 取 `filp_open / kernel_read / kernel_write`，把 `enforce / policyvers / checkreqprot / status` 四条当前真实值抄进镜像。`mir=4` 就是四条都抄成了；小于 4 说明有文件没读到。

## 生效范围

- 缺省 `uid=all`：`current_uid() >= 10000` 的所有应用进程；system_server(1000)、root(0)、shell(2000) 不碰。
- 可用 `uid=10123` 或 `uid=10123,10188`（最多 8 个）收窄。
- 只劫持只读打开；带 `O_WRONLY` / `O_RDWR` 的（如 `setenforce`）完全放过。

## 重定向表

| 原路径 | 镜像文件 |
|---|---|
| `/sys/fs/selinux/enforce` | `$dir/.sv0` |
| `/sys/fs/selinux/policyvers` | `$dir/.sv1` |
| `/sys/fs/selinux/checkreqprot` | `$dir/.sv2` |
| `/sys/fs/selinux/status` | `$dir/.sv3` |
| `/sys/fs/selinux/policy` | `$dir/.sv4`（需手动放） |

原地改写路径串，要求镜像路径不短于原串，所以 `dir` 默认 `/data/local/tmp`（`/data/local/tmp/.sv0` 共 19 字节）。

`policy` 是几 MB 的二进制策略，模块不抄；需要时手动 `cp /sys/fs/selinux/policy /data/local/tmp/.sv4 && chmod 644`。

## 运行期参数

| 参数 | 作用 |
|---|---|
| （空） | 默认全部应用生效 |
| `uid=10123,10188` | 只对指定 uid 生效 |
| `dir=/data/local/tmp` | 镜像目录，越短越好 |
| `refresh` | 重抄一遍镜像（切换 enforce / OTA 后用） |
| `on` / `off` | 暂停 / 恢复重定向 |
| `verbose=1` | 重定向写 dmesg（排错） |

## 边界

- 只覆盖这五条路径；不解除任何 SELinux 限制；`access()` / `statfs()` / `statx()` 未伪装，fstat 的 st_dev / label 也不对，针对性检测能一眼看穿“读到的不是 selinuxfs”。
- 默认全应用 + `openat` 是高频 syscall，可能把 Hunter 的 `Check Root For SideChannel` 顶回来；只想解决某一条时用 `uid=` 收窄。
- 若上游隐藏在 `openat` 上先短路，`hit` 全 0，本模块进不来。

## 编译

```sh
git clone --depth=1 https://github.com/bmax121/KernelPatch
export KP_DIR=$PWD/KernelPatch
export TARGET_COMPILE=aarch64-linux-gnu-
make
```

## License

GPL-2.0
