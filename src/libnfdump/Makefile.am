
BUILT_SOURCES = filter/grammar.h
AM_YFLAGS = -d

libnfdump_la_CPPFLAGS = -I$(top_srcdir)/src -I$(top_srcdir)/src/include -I$(top_srcdir)/src/inline -I$(top_srcdir)/src/libnffile -I$(srcdir)/decode -I$(srcdir)/sgregex

# libnfdump sources
filter = filter/grammar.y filter/scanner.l filter/filter.c filter/filter.h filter/ipconv.c filter/ipconv.h ../include/rbtree.h
regex = sgregex/sgregex.c sgregex/sgregex.h
digest  = digest/md5.c digest/md5.h digest/sha256.c digest/sha256.h
maxmind = maxmind/maxmind.c maxmind/maxmind.h maxmind/mmhash.c maxmind/mmhash.h
tor = tor/tor.c tor/tor.h 
EXTRA_DIST = dns/license.txt ja4/Readme.md

decode  = dns/codec.c dns/codec.h dns/dns.c dns/dns.h dns/mappings.c dns/mappings.h
decode += ssl/ssl.c ssl/ssl.h ja3/ja3.c ja3/ja3.h ja4/ja4.c ja4/ja4.h

if ENABLE_JA4
decode += ja4/ja4s.c
endif


lib_LTLIBRARIES = libnfdump.la 
libnfdump_la_SOURCES = $(filter) $(maxmind) $(tor) $(regex) $(decode) $(digest) ../libnffile/vcs_track.h
libnfdump_la_LDFLAGS = -release @VERSION@
libnfdump_la_LIBADD = $(LIBATOMIC)
 
CLEANFILES = filter/lex.yy.c filter/grammar.c filter/grammar.h filter/scanner.c filter/scanner.h *.gch
