<p align="center">
  <img src="docs/images/tlania-logo.webp" alt="Logotipo oficial de Tlania: Tania junto al emblema de la T, la pirámide y la serpiente emplumada" width="360">
</p>

<h1 align="center">PacketBL de Tlania</h1>

<p align="center">
  <strong>Filtra las llamadas que llegan desde direcciones con mala reputación.</strong><br>
  Parte de <strong>Tlania</strong> · Basado en <strong>Issabel 5</strong> · Software libre<br>
  <strong>Versión 0.1.0-beta.1 (beta)</strong>
</p>

> **Versión beta.** Tlania funciona de punta a punta y las funciones de la versión 0.1.0 ya están
> definidas, pero sigue en pruebas y corrección de errores: todavía puede cambiar y tener errores.
> Recomendamos probarla en equipos de prueba y no en una central que esté dando servicio. Los
> comentarios y reportes de errores son bienvenidos.

<p align="center">
  <img src="docs/images/cenefa-greca-escalonada-01.webp" alt="" width="820">
</p>

## ¿Qué es?

**PacketBL** revisa las conexiones nuevas que llegan a la central y las compara con listas
negras públicas de direcciones maliciosas (RBL o DNSBL). Si una dirección está en la lista, la
conexión se rechaza antes de llegar a la telefonía.

## ¿Qué permite hacer?

- **Bloquear** conexiones SIP de direcciones con mala reputación.
- **Elegir las listas negras:** el administrador decide qué listas consultar; por defecto no se
  consulta ni se informa a ninguna.
- **Informar bloqueos** a una lista negra, si el administrador lo configura.
- **Seguro ante fallas:** si el servicio no está en marcha, el tráfico sigue pasando.

## Dentro de Tlania

Trabaja después del firewall de Tlania y junto al bloqueo de intentos de acceso del módulo de
seguridad.

Como todo Tlania, habla español de México de serie: los mensajes de voz que escuchan quienes
llaman los pone **Tania**, la mascota del proyecto (ver [tlania-sounds-es-mx](https://github.com/tlaniapbx/tlania-sounds-es-mx)).

## Cómo obtenerlo

Viene incluido en Tlania. Se instala con la **imagen de instalación (ISO)** o con la
**instalación por red** sobre un Debian 13 recién instalado; las instrucciones, descargas y el
manual del usuario están en [tlania-distro](https://github.com/tlaniapbx/tlania-distro). Una vez instalado se administra desde el
navegador y se mantiene al día con las actualizaciones del sistema.

## Sobre qué funciona

Tlania usa una base moderna y con soporte a largo plazo: **Debian 13**, **Asterisk 24 LTS**,
**PHP 8.4** y **MariaDB**.

Tlania sigue [Versionado Semántico](https://semver.org/lang/es/): la versión actual es una
versión alfa y **1.0.0** será la primera versión estable. Los detalles están en el README de
[tlania-distro](https://github.com/tlaniapbx/tlania-distro#versiones).

## Basado en Issabel 5

PacketBL es un fork de la versión de Zevenet del programa PacketBL original desarrollado por
Russell Miller. Llega a Tlania a través de **Issabel 5**; se conservan las licencias y los
avisos de autoría del software original.

## El proyecto Tlania

PacketBL de Tlania es una de las piezas del proyecto, que vive en
[github.com/tlaniapbx](https://github.com/tlaniapbx): la consola web
([tlaniaPBX](https://github.com/tlaniapbx/tlaniaPBX)), los módulos (reportes, seguridad, correo,
sistema y más), el motor de telefonía, las voces de Tania y la distribución completa con su
instalador y su manual ([tlania-distro](https://github.com/tlaniapbx/tlania-distro)).

**Para desarrolladores:** el programa se ejecuta como `packetbl [-f config] [-p pidfile] [-q] [-F] [-d nivel] [-V] [-h]`
(`-F` lo mantiene en primer plano).
**Para desarrolladores:** la guía para contribuir está en [CONTRIBUTING.md](CONTRIBUTING.md).

## Licencia

GPLv2 o posterior, según las cabeceras de `packetbl.c` y `pbl_core.c` (ver `COPYING`, `LICENSE` —texto GPLv3 heredado de Issabel Foundation—, `NOTICE` y `COPYRIGHT.md`). Los componentes de terceros incluidos
conservan su propia licencia; la lista está en `THIRD_PARTY.md`.

Tlania se distribuye con paquetes de Debian 13; Tlania no es Debian ni está respaldada por el
proyecto Debian.

## Aviso sobre terceros

Todos los nombres de productos y empresas son marcas comerciales™ o marcas registradas® de sus
respectivos titulares; su uso no implica afiliación ni respaldo. ASTERISK y DAHDI son marcas
registradas de Digium, Inc.

## Créditos

Tlania está basada en [Issabel 5](https://www.issabel.org/) y es software de código abierto.
Este repositorio conserva las licencias y los avisos de copyright del software original.

Tlania es desarrollada por **Evert Daniel Romero Garrido**
([tlaniapbx@gmail.com](mailto:tlaniapbx@gmail.com)).

Para agilizar su construcción, el proyecto se apoyó en **Claude Opus 5.5** a través de
**Claude Code**, como asistente en: la actualización del código, la adaptación a la plataforma
actual, el empaquetado, las pruebas automáticas, la revisión de seguridad, el instalador, la
migración desde Issabel 5 y la documentación.
