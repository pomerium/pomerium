# Shared by the suite Makefiles: the Pomerium image under test.
#
# By default the suites build the image from the current source tree, so they
# test the code that is checked out (the same build the compose stack in
# internal/acceptance uses). Set POMERIUM_IMAGE to test another image instead,
# e.g. POMERIUM_IMAGE=pomerium/pomerium:main.

POMERIUM_SOURCE_IMAGE := pomerium-acceptance:local
export POMERIUM_IMAGE ?= $(POMERIUM_SOURCE_IMAGE)

REPO_ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/../../..)

# Keep `help` the default target of the including Makefile.
.DEFAULT_GOAL := help

.PHONY: image
image:
ifeq ($(POMERIUM_IMAGE),$(POMERIUM_SOURCE_IMAGE))
	docker build --build-arg POMERIUM_OFFICIAL_BUILD=1 -t $(POMERIUM_SOURCE_IMAGE) $(REPO_ROOT)
else
	@echo "Using prebuilt image $(POMERIUM_IMAGE)"
endif
