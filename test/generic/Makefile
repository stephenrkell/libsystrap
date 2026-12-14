include ../generic-setup.mk
# Now we have ARCH

# unless we are the default-goal-defining case (subdirs only), do some tests
ifneq ($(dirname)$(ARCH)$(MAKECMDGOALS),generic)

arch := $(ARCH)
ifeq ($(arch),)
$(error Logic error: could not set ARCH)
endif

vpath %.c ..

ifeq ($(arch),i386)
ifeq ($(shell uname -m),x86_64)
CFLAGS += -m32
ASFLAGS += -m32
LDFLAGS +=  -Wl,-melf_i386
endif
endif

ALLTESTS := hello time truemk-execve truesh-execve sigreturn clone #read write
.PHONY: default
default: $(foreach m,preload chain,$(foreach t,$(ALLTESTS),$(t) run-$(t)-$(m).stamp))

include $(srcroot)/test/rules.mk

clean::
	rm -f $(ALLTESTS)

CFLAGS += -g -fPIC

# freestanding C tests (not hello or clone)
$(filter-out clone,$(filter-out hello,$(ALLTESTS))): \
LDFLAGS += -nostdlib -nostartfiles -ffreestanding -no-pie
# while glibc bug 25486 is unresolved, we need to link in libc as well as just the ld.so :-(
$(filter-out hello,$(ALLTESTS)): LDLIBS += $(LDSO) -Wl,--no-as-needed -lc

time sigreturn: CFLAGS += -nostdinc $(LIBC_CFLAGS) -I$(srcroot)/include
time sigreturn: $(srcroot)/build/$(arch)/libsystrap.a

run-truemk-execve-preload.stamp run-truemk-execve-chain.stamp: truemk
run-truesh-execve-preload.stamp run-truesh-execve-chain.stamp: truesh
truemk: $(srcroot)/test/generic/truemk
	ln -s "$<" "$@" || true
truesh: $(srcroot)/test/generic/truesh
	ln -s "$<" "$@" || true

run-time-preload.stamp: time
	LD_PRELOAD=$(PRELOAD_BINARY) ./time; test $$? -lt 128 && touch $@
run-time-chain.stamp: time
	$(CHAIN_BINARY) ./time; test $$? -lt 128 && touch $@

endif # ifneq just-generic
