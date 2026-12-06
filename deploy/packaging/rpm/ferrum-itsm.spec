%{!?_unitdir:%define _unitdir /usr/lib/systemd/system}

Name:           ferrum-itsm
Version:        %{_ferrum_version}
Release:        1%{?dist}
Summary:        KISS, memory-safe modular ITSM & CMDB server written in Rust
License:        GPL-3.0-or-later
URL:            https://github.com/0xNath/ferrum-itsm

Requires(post): systemd
Requires(preun): systemd
Requires(postun): systemd

%description
Self-contained ITSM & CMDB server written from scratch in Rust with zero
unsafe code. Supports SQLite and PostgreSQL 16+, hierarchical entity RBAC,
ITIL ticket workflows, SLA engine, CMDB impact graph, DAG workflows,
Knowledge Base, Sovereign AI Copilot, Ephemeral Vault, SIEM compliance
exports, live WebSockets, and tamper-evident SHA-256 audit logging.

%install
install -D -m 0755 %{_ferrum_bin} %{buildroot}%{_bindir}/ferrum-itsm
install -D -m 0644 %{_ferrum_service} %{buildroot}%{_unitdir}/ferrum-itsm.service
install -D -m 0640 %{_ferrum_config} %{buildroot}%{_sysconfdir}/ferrum-itsm/config.toml

%post
%if %{defined systemd_post}
%systemd_post ferrum-itsm.service
%else
if [ "$1" -eq 1 ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || :
fi
%endif

%preun
%if %{defined systemd_preun}
%systemd_preun ferrum-itsm.service
%else
if [ "$1" -eq 0 ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl --no-reload disable --now ferrum-itsm.service >/dev/null 2>&1 || :
fi
%endif

%postun
%if %{defined systemd_postun_with_restart}
%systemd_postun_with_restart ferrum-itsm.service
%else
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || :
  if [ "$1" -ge 1 ]; then
    systemctl try-restart ferrum-itsm.service >/dev/null 2>&1 || :
  fi
fi
%endif

%files
%attr(0755,root,root) %{_bindir}/ferrum-itsm
%attr(0644,root,root) %{_unitdir}/ferrum-itsm.service
%dir %attr(0750,root,root) %{_sysconfdir}/ferrum-itsm
%config(noreplace) %attr(0640,root,root) %{_sysconfdir}/ferrum-itsm/config.toml

%changelog
* Sun Dec 06 2026 Ferrum ITSM Maintainers <maintainers@ferrum-itsm.local> - 0.8.0-1
- Release 0.8.0: first-class Entity Management and IAM Users/Roles consoles, Waves 1-4 UX/UI overhaul (2-column ticket workbench, grouped RBAC-scoped navbar, create-time portal attachments, pure-DOM Markdown KB reader, CMDB dependency topology, CAB DAG collision avoidance, readable Service Catalog tickets, and Audit Trail overhaul).

* Sun Dec 06 2026 Ferrum ITSM Maintainers <maintainers@ferrum-itsm.local> - 0.7.1-1
- Fix Referrer-Policy header (same-origin) so browser HTML form POSTs send Origin instead of null; mark workspace crates publish = false for cargo-deny.

* Sun Dec 06 2026 Ferrum ITSM Maintainers <maintainers@ferrum-itsm.local> - 0.7.0-1
- Release 0.7.0: security hardening, dual-DB performance indexes, live hybrid UX, backup verification, and dependency updates.

* Sat Dec 05 2026 Ferrum ITSM Maintainers <maintainers@ferrum-itsm.local> - 0.6.0-1
- Initial RPM package for Fedora, RHEL, Rocky, AlmaLinux, and openSUSE.
