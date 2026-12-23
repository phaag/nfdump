Name:		nfdump
Version:	1.7.11
Release:	%mkrel 0
Summary:	NetFlow collecting and processing tools
License:	BSD
Packager:	Richard REY (Rexy)
Group:		Networking/Other
Source0:	%{name}-%{version}.tar.gz
BuildRequires:	lib64rrdtool-devel
BuildRoot:	%{_tmppath}/%{name}-root
Url:		https://github.com/phaag/nfdump

%description
nfdump is a toolset in order to collect and process netflow/ipfix and sflow data
sent from netflow/sflow compatible devices.
The toolset contains several collectors to collect flow data:
- nfcapd supports netflow v1, v5/v7,v9 and IPFIX
- sfcapd support sflow
- nfpcapd converts pcap data read from a host interface or from pcap files.
nfdump is now a multi-threaded program and uses parallel threads mainly for reading, writing and processing flows as well as for sorting.

%prep
rm -rf $RPM_BUILD_ROOT
%setup -q

%build
./autogen.sh
%define configure_args --enable-nfprofile --disable-static
%configure %{configure_args}
%make_build

%install
%make_install
chmod 0644 AUTHORS ChangeLog README.md
rm -f %{buildroot}%{_libdir}/*.la

%clean
rm -rf $RPM_BUILD_ROOT

%files
%defattr(-,root,root)
%license LICENSE
%doc AUTHORS ChangeLog README.md
%{_bindir}/*
%{_libdir}/*
%{_sysconfdir}/*
%{_mandir}/man1/*

%changelog
* Wed Dec 23 2026 Peter Haag <peter@people.ops-trust.net>
- Version 1.7.11 - 1.7.x receives security fixes only from now on (1.7.11.x)
- Security fixes (GHSA-68qf-3r5m-mmqg, GHSA-x3v8-5cv7-273c, GHSA-r3px-gc3q-hvgr) and code hardening

* Mon Sep 07 2026 Peter Haag <peter@people.ops-trust.net>
- Version 1.7.10
- Fix bidirectional flow (-b/-B) aggregation broken by gcc -O3 builds (#690)

* Thu Aug 27 2026 Peter Haag <peter@people.ops-trust.net>
- Version 1.7.9
- Drop --enable-nftrack and --disable-rpath: no longer valid configure options

* Sun Nov 26 2023 Richard REY <Rexy>
- Version 1.7.3 for ALCASAR 3.6.1
