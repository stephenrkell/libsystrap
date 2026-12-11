# We are included from makefiles where the tests are supposed to be generic.
# we may want to run them for multiple architectures, e.g. both x86_64 and i386.
# So we provide a way to operate in a per-arch dir and vpath our sources to ..

# calling makefile... the penultimate member of MAKEFILE_LIST
# Use $(word $(words $(wordlist 2, ... ))) to index at the penultimate position
# i.e. by counting the length of a list one smaller than the full list.
including_makefile := $(realpath $(word $(words $(wordlist 2, 99, $(MAKEFILE_LIST))),$(MAKEFILE_LIST)))
#$(info We think the including makefile is $(including_makefile))
including_dirname := $(patsubst %/,%,$(dir $(including_makefile)))
#$(info We think the including dir is $(including_dir))

dirname := $(notdir $(realpath .))
$(info dirname is $(dirname))
ifeq ($(dirname),$(notdir $(including_dirname)))
# if we're run from the generic dir, it might mean we want to run multiple
# arches' tests in their own subdir... if we don't have ARCH

ifeq ($(ARCH),)
# no arch... set a default goal and use per-arch subdirs to do anything

ifeq ($(MAKECMDGOALS),)
# no goals? no problem
GOALS := default
endif
# whatever your goals, we can make them
.PHONY: $(GOALS)
$(GOALS):
	for arch in `m=$$(uname -m); case "$$m" in (x86_64) echo x86_64 i386 ;; (*) echo "$$m" ;; esac`; do \
             mkdir -p $${arch} && \
             $(MAKE) -C $${arch} -f ../Makefile $(GOALS); \
        done
else
# yes-arch generic-dir case
# we can run in-place
srcroot := ../..
endif # arch is empty

# what next? we run our tests in-place, i.e. test rules follow endif

else # ... our dirname is *not* the generic dir
# if run from another directory, assume it names the architecture
# and is under

# our dirname is *not* 'generic'
ARCH ?= $(dirname)
srcroot := ../../..
endif
