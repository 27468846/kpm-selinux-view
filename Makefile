# selinux-view.kpm
#
#   git clone --depth=1 https://github.com/bmax121/KernelPatch
#   export TARGET_COMPILE=aarch64-linux-gnu-
#   make KP_DIR=/path/to/KernelPatch
#
# 产物：selinux-view.kpm（可重定位 ELF），推到手机后用管理器「内核模块 / KPM」页加载。

ifndef TARGET_COMPILE
    $(error 请先 export TARGET_COMPILE=/path/to/aarch64-none-elf- 或 aarch64-linux-gnu-)
endif

KP_DIR ?= $(CURDIR)/../KernelPatch
MODULE := selinux-view.kpm
OBJ    := selinux-view.o
SRC    := src/main.c

CC := $(TARGET_COMPILE)gcc

INCLUDE_DIRS  := include patch/include linux/include linux/arch/arm64/include linux/tools/arch/arm64/include
INCLUDE_FLAGS := $(foreach dir,$(INCLUDE_DIRS),-I$(KP_DIR)/kernel/$(dir))

CFLAGS ?= -O2 -Wall -Wextra -Wno-unused-parameter \
          -mgeneral-regs-only \
          -fno-pic -fno-builtin -fno-stack-protector \
          -fno-tree-loop-distribute-patterns \
          -fno-asynchronous-unwind-tables -fno-unwind-tables

all: $(MODULE)

$(OBJ): $(SRC)
	$(CC) $(CFLAGS) $(INCLUDE_FLAGS) -c -O2 -o $@ $<

$(MODULE): $(OBJ)
	$(CC) -r -o $@ $<
	@echo "==> $@  $(shell stat -c %s $@ 2>/dev/null) bytes"

push: $(MODULE)
	adb push $(MODULE) /sdcard/

clean:
	rm -f $(OBJ) $(MODULE)

.PHONY: all push clean
