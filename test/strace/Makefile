THIS_MAKEFILE := $(lastword $(MAKEFILE_LIST))

include ../generic-setup.mk

# What test cases do we want to run?
# For a variety of programs, we collect the logs via both strace and trace-syscalls-ld
# and compare.

# Cases need to be single files with a one-line command lines
cases := true

.PHONY: default
default: $(foreach c,$(cases),check-$(c))

check-%: %.trace-syscalls.trace %.strace.trace

%.trace-syscalls.trace: %.trace-syscalls.filttrace
	$(dir $(THIS_MAKEFILE))/norm.trace-syscalls-ld < $< > $@

%.trace-syscalls.filttrace: %.trace-syscalls.fulltrace
	$(dir $(THIS_MAKEFILE))/filter.trace-syscalls-ld < $< > $@

%.trace-syscalls.fulltrace:
	TRACE_SYSCALLS_TRACE_FD=3 $(srcroot)/build/$(ARCH)/trace-syscalls-ld.so \
	    $(shell cat $(realpath $(dir $(THIS_MAKEFILE)))/$*) \
	               1>$*.trace-syscalls.out 2>$*.trace-syscalls.err 3>$@ \
	    || { rm -f   $*.trace-syscalls.out   $*.trace-syscalls.err   $@; false; }
