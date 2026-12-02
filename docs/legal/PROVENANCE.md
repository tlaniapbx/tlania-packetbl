<!--
SPDX-FileCopyrightText: 2026 Evert Daniel Romero Garrido <tlaniapbx@gmail.com>
SPDX-License-Identifier: GPL-3.0-or-later
-->
# Procedencia - tlania-packetbl

Este documento no constituye asesoría legal. Registra de dónde proviene `tlania-packetbl` para poder
rastrear la cadena de licencias. Los valores desconocidos se escriben `NOASSERTION`; ninguno se
supone.

| Dato | Valor | Evidencia |
|---|---|---|
| Repositorio de Tlania | https://github.com/tlaniapbx/tlania-packetbl | `git remote -v`: remoto `official` |
| Proyecto original (upstream) | https://github.com/IssabelFoundation/packetbl | Convención de nombres y `docs/legal/PROVENANCE.md` de tlania-distro; aquí no hay ningún remoto upstream configurado, por lo que no se puede comprobar con los remotos locales |
| Rama del upstream | NOASSERTION | No se puede obtener sin conexión; no hay referencias `upstream/*` |
| Commit del punto de bifurcación | NOASSERTION | El historial de git se reescribió una vez con filter-repo; no se puede obtener sin conexión |
| Primer commit local | NOASSERTION | No se puede calcular sin conexión |
| Licencia original (por evidencia) | packetbl.c y pbl_core.c: «either version 2 of the License, or (at your option) any later version» (GPL-2.0-or-later). COPYING es la GPLv2; LICENSE es el texto de la GPLv3 conservado de Issabel; `NOTICE` declara GPL-2.0-or-later. Los archivos de soporte de Autoconf llevan sus propios avisos (config.guess, config.sub: GPL-2.0-or-later con la excepción de Autoconf; configure: FSFUL; install-sh: aviso de permiso del M.I.T.; aclocal.m4: ninguno). | Cabeceras de los archivos; `NOTICE`; `REUSE.toml` |

## Cambios de Tlania

Correcciones de compilación y endurecimiento de packetbl.c y pbl_core.c (primera modificación 2026-11-16 según las cabeceras de los archivos), la integración de Tlania con nftables (tlania/), unidad de systemd, pruebas, empaquetado de Debian, CI y documentación, confirmados por Evert Daniel Romero Garrido.

## Notas

La cadena de origen es Elastix (PaloSanto Solutions S.A.), luego Issabel y luego Tlania PBX. Las
licencias sin determinar se registran en `reports/license-audit/unresolved-licenses.csv` del
repositorio [tlania-distro](https://github.com/tlaniapbx/tlania-distro); los archivos asignados a
`LicenseRef-Tlania-Unresolved` en `REUSE.toml` forman parte de ese registro. Evidencia y puntos
abiertos: `COPYRIGHT.md`, `REUSE.toml`, `NOTICE` y `THIRD_PARTY.md`.
