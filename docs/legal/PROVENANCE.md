<!--
SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
SPDX-License-Identifier: GPL-3.0-or-later
-->
# Provenance - tlania-packetbl

Not legal advice. Unknown values are `NOASSERTION`; none is guessed.

| Item | Value |
|---|---|
| Tlania repository | https://github.com/tlaniapbx/tlania-packetbl (git remote `official`) |
| Upstream project | https://github.com/IssabelFoundation/packetbl (naming convention and `tlania-distro/docs/legal/PROVENANCE.md`; no upstream remote is configured here, so it is not verifiable from the local remotes) |
| Upstream branch | NOASSERTION (not derivable offline; no `upstream/*` refs) |
| Fork-point commit | NOASSERTION (git history was rewritten once with filter-repo; not derivable offline) |
| Original license (by evidence) | packetbl.c and pbl_core.c: "either version 2 of the License, or (at your option) any later version" (GPL-2.0-or-later). COPYING is GPLv2; LICENSE is GPLv3 text kept from Issabel; NOTICE declares GPL-2.0-or-later. Autoconf support files carry their own notices (config.guess, config.sub: GPL-2.0-or-later with the Autoconf exception; configure: FSFUL; install-sh: M.I.T. permission notice; aclocal.m4: none). |
| Current branch | `chore/license-compliance` (from `debian13`) |

## Tlania changes

Build fixes and hardening of packetbl.c and pbl_core.c (first modification 2026-11-16 per the file headers), the Tlania nftables integration (tlania/), systemd unit, tests, Debian packaging, CI and documentation, committed by Evert Daniel Romero Garrido.

## Notes

The upstream chain is Elastix (PaloSanto Solutions S.A.) to Issabel to Tlania PBX. The incident for this
repository is UL-011 in `tlania-distro/reports/license-audit/unresolved-licenses.csv`.
