# Componentes de terceros

Código escrito por otros e incluido (vendorizado) en este repositorio. Cada componente conserva su
propia licencia; la autoridad es el archivo de licencia o la cabecera que se nombra aquí. Las
versiones y las licencias se leen de los propios archivos; «not stated» significa que el archivo
incluido no la declara.

| Componente | Versión | Licencia | Path |
|---|---|---|---|
| PacketBL (Russell Miller y colaboradores, véase `AUTHORS`; modificado por Tlania) | 0.6-beta4 | GPL-2.0-or-later (cabeceras de `packetbl.c` y `pbl_core.c`; `COPYING`) | raíz del repositorio (`packetbl.c`, `pbl_core.c`, `configure.in`) |
| `config.guess`, `config.sub` (Free Software Foundation, Inc.) | not stated | GPL-2.0-or-later con la excepción de Autoconf (cabeceras) | raíz del repositorio |
| `configure` (generado por GNU Autoconf, Free Software Foundation, Inc.) | Autoconf 2.73 | FSFUL («unlimited permission to copy, distribute and modify it», cabecera) | raíz del repositorio |
| `install-sh` (Massachusetts Institute of Technology, 1991) | not stated | aviso de permiso del M.I.T. (cabecera); el identificador SPDX más cercano es HPND-sell-variant, pendiente de revisión | raíz del repositorio |
| `aclocal.m4` (macro ACX_PTHREAD, GNU Autoconf Macro Archive) | not stated | not stated: el archivo no nombra ninguna licencia ni titular | raíz del repositorio |

## Verificación cruzada

El repositorio tiene en la raíz `COPYING` (GPL versión 2, PacketBL) y `LICENSE` (texto de la GPL
versión 3 conservado de Issabel), ambos descritos en `NOTICE`; no hay otros archivos de licencia.
