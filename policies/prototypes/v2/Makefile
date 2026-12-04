CLANG ?= clang-14
BPFTOOL ?= /usr/local/sbin/bpftool
BASELINES_DIR ?= ../../baselines
CACHE_EXT_DIR ?= ../../../..
VMLINUX_DIR ?= $(if $(wildcard $(BASELINES_DIR)/vmlinux.h),$(BASELINES_DIR),$(if $(wildcard $(CACHE_EXT_DIR)/policies/vmlinux.h),$(CACHE_EXT_DIR)/policies,.))

ARCH ?= $(shell uname -m | sed 's/x86_64/x86/' \
			 | sed 's/arm.*/arm/' \
			 | sed 's/aarch64/arm64/' \
			 | sed 's/ppc64le/powerpc/' \
			 | sed 's/mips.*/mips/' \
			 | sed 's/riscv64/riscv/' \
			 | sed 's/loongarch64/loongarch/')

CLANG_BPF_SYS_INCLUDES ?= $(shell $(CLANG) -v -E - </dev/null 2>&1 \
	| sed -n '/<...> search starts here:/,/End of search list./{ s| \(/.*\)|-idirafter \1|p }')

BPF_CFLAGS = -O2 -target bpf -D__TARGET_ARCH_$(ARCH) -c -g -Wall -I$(BASELINES_DIR) -I$(VMLINUX_DIR)
USERSPACE_CFLAGS = -O2 -g -Wall -I$(BASELINES_DIR)
USERSPACE_LINKER_FLAGS = -L/usr/local/lib64 -lbpf

all: guardfifo_v2.out

vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

guardfifo_v2.bpf.o: guardfifo_v2.bpf.c $(BASELINES_DIR)/dir_watcher.bpf.h $(BASELINES_DIR)/cache_ext_lib.bpf.h
	@if [ ! -f "$(VMLINUX_DIR)/vmlinux.h" ]; then $(MAKE) vmlinux.h; fi
	$(CLANG) $(BPF_CFLAGS) $(CLANG_BPF_SYS_INCLUDES) $< -o $@

guardfifo_v2.skel.h: guardfifo_v2.bpf.o
	$(BPFTOOL) gen skeleton $< > $@

guardfifo_v2.out: guardfifo_v2.c guardfifo_v2.skel.h
	$(CLANG) $(USERSPACE_CFLAGS) $< -o $@ $(USERSPACE_LINKER_FLAGS)

clean:
	rm -f *.o *.out *.skel.h vmlinux.h

.PHONY: all clean
