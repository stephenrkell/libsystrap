THIS_MAKEFILE := $(lastword $(MAKEFILE_LIST))

include ../generic-setup.mk

# What test cases do we want to run?
# For a variety of programs, we collect the logs via both strace and trace-syscalls-ld
# and compare.

# Cases need to be single files with a one-line command lines
cases := true grep bash

# don't use wraparound loading as it perturbs the dynamic linker's syscall trace.
# The flip side is that we cannot test with workloads that do dlopen.
export TRACE_SYSCALLS_NO_WRAPAROUND_LOADER := 1
# ... do use "invoked" loading for the strace tests, i.e. we will put the dynamic
# linker on the command line as the executable, so that the task of loading it
# falls to it, just as it does for trace-syscalls-ld (which just chains to ld.so of course)

ifeq ($(ARCH),x86_64)
LDSO := /lib64/ld-linux-x86-64.so.2
else
ifeq ($(ARCH),i386)
LDSO := /lib/ld-linux.so.2
else
$(error Unrecognised architecture $(arch))
endif
endif

.PHONY: default clean
default: $(foreach c,$(cases),check-$(c))

$(foreach c,$(cases),$(eval check-$(c): $(foreach m,strace trace-syscalls-ld,$(c).$(m).trace )))
check-%:
	diff="$$( diff -u $+ )"; echo "$$diff"; test -z "$$diff"

%.trace-syscalls-ld.trace: %.trace-syscalls-ld.filttrace
	$(dir $(THIS_MAKEFILE))/norm.trace-syscalls-ld $(ARCH) < $< > $@
clean::
	rm -f *.trace-syscalls-ld.trace

%.trace-syscalls-ld.filttrace: %.trace-syscalls-ld.fulltrace
	$(dir $(THIS_MAKEFILE))/filter.trace-syscalls-ld $(ARCH) < $< > $@
clean::
	rm -f *.trace-syscalls-ld.filttrace

%.trace-syscalls-ld.fulltrace:
	TRACE_SYSCALLS_TRACE_FD=3 $(srcroot)/build/$(ARCH)/trace-syscalls-ld.so \
	    $(shell cat $(realpath $(dir $(THIS_MAKEFILE)))/$*) \
	               1>$*.trace-syscalls-ld.out 2>$*.trace-syscalls-ld.err 3>$@ \
	    || { echo "status $$?" 1>&2; rm -f   $*.trace-syscalls-ld.out   $*.trace-syscalls-ld.err   $@; false; }
clean::
	rm -f *.trace-syscalls-ld.fulltrace *.trace-syscalls-ld.out *.trace-syscalls-ld.err

%.strace.trace: %.strace.filttrace
	$(dir $(THIS_MAKEFILE))/norm.strace $(ARCH) < $< > $@
clean::
	rm -f *.strace.trace

%.strace.filttrace: %.strace.fulltrace
	$(dir $(THIS_MAKEFILE))/filter.strace $(ARCH) < $< > $@
clean::
	rm -f *.strace.filttrace

%.strace.fulltrace:
	strace -o $@ -vi \
	    $(LDSO) $(shell cat $(realpath $(dir $(THIS_MAKEFILE)))/$*) \
	               1>$*.strace.out 2>$*.strace.err \
	    || { rm -f   $*.strace.out   $*.strace.err   $@; false; }
clean::
	rm -f *.strace.fulltrace *.strace.out *.strace.err
