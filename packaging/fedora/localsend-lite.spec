Name: localsend-lite
Version: %{app_version}
Release: 1%{?dist}
Summary: Unofficial terminal client for the LocalSend protocol
License: MIT
URL: https://github.com/x0arch/localsend-lite
Source0: %{name}-%{version}.tar.gz
BuildRequires: gcc, make, openssl-devel
Suggests: wl-clipboard, xclip, libnotify
%global debug_package %{nil}

%description
Send and receive files on a trusted local network from the command line.

%prep
%autosetup

%build
%make_build

%check
make test

%install
make install PREFIX=%{_prefix} DESTDIR=%{buildroot}
bash packaging/install-service.sh %{buildroot}

%files
%license LICENSE
%{_bindir}/send
%{_prefix}/lib/systemd/user/localsend-lite.service
