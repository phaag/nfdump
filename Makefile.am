ACLOCAL_AMFLAGS = -I m4

SUBDIRS = src/libnffile src/libnfquery src/libnfdump src/output src/netflow src/collector src/maxmind src/tor
SUBDIRS += src/nfdump src/nfcapd  
SUBDIRS += src/nfanon src/nfexpire src/nfreplay . src src/inline src/include

SUBDIRS += src/sflow
SUBDIRS += src/nfmeta

if BUILD_FT2NFDUMP
SUBDIRS += src/ft2nfdump
endif

if BUILD_NFPCAPD
SUBDIRS += src/nfpcapd
endif

if BUILD_NFPROFILE
SUBDIRS += src/nfsen
endif

# The tests run every program: build all programs before src/test.
# Otherwise 'make check' on a clean tree tests programs not built yet.
SUBDIRS += src/test

SUBDIRS += man doc

pkgconfigdir = $(libdir)/pkgconfig
pkgconfig_DATA = nfdump.pc

EXTRA_DIST = LICENSE BSD-license.txt bootstrap autogen.sh UpdateChangelog.sh README.md nfdump.pc.in
EXTRA_DIST += extra/Readme.md extra/CreateSubHierarchy.pl extra/PortTracker.pm extra/flowgraph.gnuplot
EXTRA_DIST += extra/nfdump.spec extra/docker/Dockerfile.alpine extra/docker/Dockerfile.ubuntu
EXTRA_DIST += extra/examples/README.md
EXTRA_DIST += extra/examples/c/README.md extra/examples/c/Makefile extra/examples/c/read_flows.c
EXTRA_DIST += extra/examples/go/README.md extra/examples/go/go.mod extra/examples/go/main.go
EXTRA_DIST += extra/examples/lua/README.md extra/examples/lua/read_flows.lua
EXTRA_DIST += extra/examples/python/README.md extra/examples/python/nfdump.py extra/examples/python/read_flows.py
EXTRA_DIST += extra/examples/rust/README.md extra/examples/rust/Cargo.toml extra/examples/rust/Cargo.lock
EXTRA_DIST += extra/examples/rust/build.rs extra/examples/rust/src/main.rs
EXTRA_DIST += test/maxmind
