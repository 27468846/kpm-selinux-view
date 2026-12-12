#!/system/bin/sh
# selinux-view 镜像准备脚本（root 执行）
#
#   sh prep.sh [镜像目录]            默认 /data/local/tmp
#   sh prep.sh /data/local/tmp full  追加复制完整策略（几 MB，会慢几秒）
#
# 只做一件事：把当前真实值抄成普通文件，供模块重定向读取。
# 不修改任何系统文件，不改 SELinux 策略。

D="${1:-/data/local/tmp}"
MODE="${2:-}"

mkdir -p "$D" || exit 1

copy_one() {
    src="$1"
    dst="$2"
    if [ -r "$src" ]; then
        cp -f "$src" "$dst" 2>/dev/null
        echo "ok   $src -> $dst ($(stat -c %s "$dst" 2>/dev/null) B)"
    else
        echo "skip $src 不可读"
    fi
}

copy_one /sys/fs/selinux/enforce      "$D/.sv0"
copy_one /sys/fs/selinux/policyvers   "$D/.sv1"
copy_one /sys/fs/selinux/checkreqprot "$D/.sv2"
copy_one /sys/fs/selinux/status       "$D/.sv3"

if [ "$MODE" = "full" ]; then
    copy_one /sys/fs/selinux/policy   "$D/.sv4"
fi

chmod 644 "$D"/.sv* 2>/dev/null
echo "---"
ls -l "$D"/.sv* 2>/dev/null
echo "镜像就绪，加载参数用：uid=<目标uid> dir=$D"
