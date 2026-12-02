<!--
SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
SPDX-License-Identifier: GPL-3.0-or-later
-->
# Copyright - tlania-packetbl

Este documento no constituye asesoría legal ni una certificación de cumplimiento legal. Los datos
provienen de las cabeceras de los archivos, de `NOTICE`, de `THIRD_PARTY.md` y del historial de git;
los valores desconocidos se escriben `NOASSERTION`.

Tlania PBX es un proyecto independiente de código abierto basado en Issabel 5. Los avisos de
copyright originales se conservan sin cambios en cada archivo (el origen de este repositorio está
descrito en `docs/legal/PROVENANCE.md`). El titular del crédito de Tlania es Evert Daniel Romero
Garrido <tlaniapbx@gmail.com>; se registra solo para modificaciones propias verificadas o para
archivos originales, nunca para código de origen externo (*upstream*).

## Titulares por componente

| Componente | Titulares | Original o modificado | Licencia |
|---|---|---|---|
| packetbl.c, pbl_core.c | 2004 Russell Miller; 2017 Alvaro Cano; 2019 Nicolas Gudino (cabecera :10-12) | Modificados por Tlania (modificaciones 2026 Evert Daniel Romero Garrido) | GPL-2.0-or-later (cabecera) |
| pbl_core.h, tlania/, tests/ (archivos con etiqueta SPDX) | 2026 Evert Daniel Romero Garrido | Original de Tlania | GPL-2.0-or-later / GPL-3.0-or-later (etiquetas SPDX) |
| config.guess, config.sub | Free Software Foundation, Inc. (1992-2001 según la cabecera) | De terceros (Autoconf); modificados según git: 1 commit | GPL-2.0-or-later con la excepción de Autoconf (cabecera) |
| configure | Free Software Foundation, Inc. | Generado | FSFUL (cabecera) |
| install-sh | 1991 Massachusetts Institute of Technology | De terceros | Aviso de permiso del M.I.T. (cabecera); la coincidencia SPDX HPND-sell-variant es aproximada |
| aclocal.m4 y los demás archivos (packetbl.h, directresolv.h, packetbl_getstat.c, AUTHORS, ...) | NOASSERTION (aclocal.m4 contiene la macro ACX_PTHREAD y no indica titular) | Heredados | Sin cabecera: licencia no determinada |

## Original y trabajo de Tlania

- **Original:** packetbl.c y pbl_core.c: «either version 2 of the License, or (at your option) any later version» (GPL-2.0-or-later). COPYING es la GPLv2; LICENSE es el texto de la GPLv3 conservado de Issabel; `NOTICE` declara GPL-2.0-or-later. Los archivos de soporte de Autoconf llevan sus propios avisos (config.guess, config.sub: GPL-2.0-or-later con la excepción de Autoconf; configure: FSFUL; install-sh: aviso de permiso del M.I.T.; aclocal.m4: ninguno).
- **Modificaciones de Tlania:** correcciones de compilación y endurecimiento de packetbl.c y pbl_core.c (primera modificación 2026-11-16 según las cabeceras de los archivos), la integración de Tlania con nftables (tlania/), unidad de systemd, pruebas, empaquetado de Debian, CI y documentación, confirmados por Evert Daniel Romero Garrido.
- Los avisos de copyright, los autores, los titulares y los avisos de licencia originales se conservan sin cambios; no se quitó ni se reemplazó ninguno.
- El crédito de Tlania se añade solo para modificaciones verificadas o archivos originales, nunca para código heredado.
- El texto de la cabecera de cada archivo determina su licencia; las etiquetas de `LICENSE`, `NOTICE`, `README.md` y `debian/copyright` no la sustituyen.
- Los componentes de terceros conservan sus propios titulares y licencias (ver `THIRD_PARTY.md`).

## Archivos sin licencia determinada

Los archivos sin cabecera de licencia se asignan en `REUSE.toml` a `LicenseRef-Tlania-Unresolved`:
la licencia no está determinada y ese marcador no concede ninguna licencia. El registro de casos
pendientes está en `reports/license-audit/unresolved-licenses.csv`, en el repositorio
[tlania-distro](https://github.com/tlaniapbx/tlania-distro).

El logotipo y el arte de `docs/images/` no tienen licencia ni autor documentados: el titular
declarado es Evert Daniel Romero Garrido y la licencia no está determinada.

La distribución Tlania deriva de Issabel (Issabel Foundation and contributors), que a su vez deriva
de Elastix (PaloSanto Solutions S.A.); issabelPBX deriva de FreePBX 2.x. El linaje se conserva en
`NOTICE`. El nombre y el logotipo de Tlania, como marca, no están licenciados por la concesión de
derechos de autor.
