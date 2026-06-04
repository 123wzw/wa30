ARCH ?= x86_64
LINUX_ARCH ?= x86
CROSS_COMPILE ?=

CC := $(CROSS_COMPILE)clang
LLC := $(CROSS_COMPILE)llc
LLVM_STRIP := $(CROSS_COMPILE)llvm-strip
BPFTOOL ?= bpftool

VMLINUX_BTF_PATH ?= /sys/kernel/btf/vmlinux
VMLINUX_BTF_PATHS ?= $(VMLINUX_BTF_PATH) /boot/vmlinux-$(shell uname -r)
VMLINUX_BTF ?= $(firstword $(wildcard $(VMLINUX_BTF_PATHS)))

ifeq ($(VMLINUX_BTF),)
$(error Cannot find a vmlinux BTF file. Is kernel >= 5.4 with CONFIG_DEBUG_INFO_BTF?)
endif

SRC_DIR := src
OUTPUT_DIR := ../target/ebpf
BPF_OBJ := $(OUTPUT_DIR)/netfilter.bpf.o
BPF_SKEL := $(OUTPUT_DIR)/netfilter.skel.h
BPF_C_SRC := $(SRC_DIR)/netfilter.bpf.c
VMLINUX_H := $(OUTPUT_DIR)/vmlinux.h

CFLAGS := -g -O2 -Wall -Werror -D__TARGET_ARCH_$(LINUX_ARCH)
BPF_CFLAGS := $(CFLAGS) -target bpf -D__BPF_TRACING__ -I$(OUTPUT_DIR)

.PHONY: all clean vmlinux

all: $(BPF_OBJ) $(BPF_SKEL)

$(OUTPUT_DIR):
	mkdir -p $(OUTPUT_DIR)

vmlinux: $(VMLINUX_H)

$(VMLINUX_H): $(VMLINUX_BTF) | $(OUTPUT_DIR)
	$(BPFTOOL) btf dump file $< format c > $@

$(BPF_OBJ): $(BPF_C_SRC) $(VMLINUX_H) | $(OUTPUT_DIR)
	$(CC) $(BPF_CFLAGS) -c $< -o $@
	$(LLVM_STRIP) -g $@

$(BPF_SKEL): $(BPF_OBJ) | $(OUTPUT_DIR)
	$(BPFTOOL) gen skeleton $< > $@

clean:
	rm -rf $(OUTPUT_DIR)
