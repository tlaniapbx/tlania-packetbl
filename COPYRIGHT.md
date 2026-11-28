<!--
SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
SPDX-License-Identifier: GPL-3.0-or-later
-->
# Copyright - tlania-packetbl

Not legal advice and not a legal certification of compliance. Facts below come from file headers,
`NOTICE`, `THIRD_PARTY.md` and git history; unknown values are `NOASSERTION`.

Tlania PBX is an independent open source project based on Issabel 5. Original copyright notices
are kept verbatim in every file (see `docs/legal/PROVENANCE.md` for the origin of this repository).
The Tlania credit holder is Evert Daniel Romero Garrido <tlaniapbx@gmail.com>; it is recorded only for
verified own modifications or original files, never for upstream code.

## Holders per component

| Component | Holders | Original or modified | License |
|---|---|---|---|
| packetbl.c, pbl_core.c | 2004 Russell Miller; 2017 Alvaro Cano; 2019 Nicolas Gudino (header :10-12) | Modified by Tlania (modifications 2026 Evert Daniel Romero Garrido) | GPL-2.0-or-later (header) |
| pbl_core.h, tlania/, tests/ (files tagged with SPDX) | 2026 Evert Daniel Romero Garrido | Original Tlania | GPL-2.0-or-later / GPL-3.0-or-later (SPDX tags) |
| config.guess, config.sub | Free Software Foundation, Inc. (1992-2001 per header) | Third-party (Autoconf); modified per git: 1 commit | GPL-2.0-or-later with the Autoconf exception (header) |
| configure | Free Software Foundation, Inc. | Generated | FSFUL (header) |
| install-sh | 1991 Massachusetts Institute of Technology | Third-party | M.I.T. permission notice (header); SPDX match HPND-sell-variant is approximate |
| aclocal.m4 and remaining files (packetbl.h, directresolv.h, packetbl_getstat.c, AUTHORS, ...) | NOASSERTION (aclocal.m4 holds the ACX_PTHREAD macro and states no holder) | Inherited | No header: license not determined |

## Original and Tlania work

- Original: packetbl.c and pbl_core.c: "either version 2 of the License, or (at your option) any later version" (GPL-2.0-or-later). COPYING is GPLv2; LICENSE is GPLv3 text kept from Issabel; NOTICE declares GPL-2.0-or-later. Autoconf support files carry their own notices (config.guess, config.sub: GPL-2.0-or-later with the Autoconf exception; configure: FSFUL; install-sh: M.I.T. permission notice; aclocal.m4: none).
- Tlania modifications: Build fixes and hardening of packetbl.c and pbl_core.c (first modification 2026-11-16 per the file headers), the Tlania nftables integration (tlania/), systemd unit, tests, Debian packaging, CI and documentation, committed by Evert Daniel Romero Garrido.

## Pending

- Files without a license header are mapped in `REUSE.toml` to `LicenseRef-Tlania-Unresolved` (license not
  determined, no license granted by the placeholder). Incident register: `tlania-distro/reports/license-audit/unresolved-licenses.csv` (UL-011).
- Logo and art under `docs/images/` have no documented license or author (media incident MED-01).
