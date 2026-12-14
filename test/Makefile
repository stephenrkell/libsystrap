ARCH ?= $(shell gcc -print-multiarch | sed 's/-.*//' )

# We have various subdirs:
# $(ARCH): arch-specific programs that exercise the tracing example client
# generic: portable programs that exercise the tracing example client
# client: tests that exercise the libsystrap API
# support: tests that sanity-check the supporting libraries (libx86decode, ...)

# Since the tracing example client now has two forms -- preload and chain-load --
# we run the tracing tests against both of those.
# TODO: once the tracer is more mature, we want to cross-check its traces
# against those from strace.

.PHONY: default
default: generic-recursive $(ARCH)-recursive

.PHONY: generic-recursive x86_64-recursive i386-recursive
generic-recursive x86_64-recursive i386-recursive: %-recursive:
	MODE=chain $(MAKE) -C $*
	MODE=preload $(MAKE) -C $*
# strace is just for chain, for now... we don't need to set MODE
.PHONY: strace-recursive
strace-recursive:
	$(MAKE) -C strace

.PHONY: client-recursive support-recursive
client-recursive:
	$(MAKE) -C client
support-recursive:
	$(MAKE) -C support

.PHONY: clean
clean:
	for d in generic x86_64 i386 support client; do \
            $(MAKE) -C $$d clean; \
        done

