# PacketBL

PacketBL es un fork de la versión de Zevenet del programa PacketBL original desarrollado por
Russell Miller.

Conecta netfilter con el espacio de usuario para comprobar si una IP de origen es maliciosa
usando un servidor DNS como base de datos en tiempo real (RBL o DNSBL). Recibe los paquetes por
la cola de netfilter (NFQUEUE) y rechaza o descarta la conexión si el servidor DNS resuelve la
IP consultada. Las listas negras las mantienen proveedores de seguridad especializados (ver
https://en.wikipedia.org/wiki/Comparison_of_DNS_blacklists). En Tlania no se consulta ni se
informa a ningún RBL por defecto: el administrador agrega sus zonas `blacklistbl` en
`/etc/packetbl/packetbl.conf` y, para informar bloqueos, la `url` de la acción `tlaniarbl`
(`/etc/fail2ban/action.d/tlaniarbl.local`). Funciones: un hilo por paquete revisado, consultas directas a un
servidor DNS determinado, aceptación de paquetes cuando la cola está llena (fail-over, desde
Linux 3.6), tamaño de cola configurable y archivo de configuración elegible con `-f`.

Modernización (rama `modernization`)
----

Este fork porta PacketBL a **AlmaLinux 10 con nftables**, junto con los forks `security`
(dueño de la tabla `inet tlania` y de la jaula `asterisk`) y `portknock`.

- **Empaquetado:** sin la biblioteca libpool incluida ni escrituras en `/usr/include`;
  libnetfilter_queue y ldns se detectan con pkg-config. Requisitos de compilación (EL10 con CRB
  y EPEL): gcc, make, pkgconf, dotconf-devel, libnetfilter_queue-devel, libnfnetlink-devel y
  ldns-devel; `configure` se genera desde `configure.in` con `autoconf`. La unidad systemd va
  en `%{_unitdir}` y el paquete requiere `tlania-security` y `nftables`.
- **nftables:** `packetbl.service` carga `/usr/share/packetbl/packetbl.nft`, que agrega la
  cadena base `packetbl` a la tabla `inet tlania`:

      chain packetbl {
          type filter hook input priority filter + 10; policy accept;
          iif "lo" return
          ip saddr @whitelist_v4 return
          meta nfproto ipv4 meta l4proto { udp, tcp } th dport { 5060, 5061, 5066, 5067 } ct state new queue num 1 bypass
      }

  La cadena corre después de la cadena de entrada de Tlania, así que las reglas del
  cortafuegos, los bloqueos de fail2ban y la lista blanca se aplican antes; un ACCEPT de
  packetbl no deja pasar un paquete que el cortafuegos descarta. Con `bypass`, si packetbl no
  está corriendo los paquetes se aceptan (falla abierto); también se aceptan si la cola está
  llena o si se supera `Threadmax`. El servicio borra la cadena al detenerse y una recarga del
  cortafuegos la conserva. La cola (1) debe coincidir con `Queueno` en
  `/etc/packetbl/packetbl.conf`. Solo IPv4: el tráfico IPv6 no se encola.
- **Línea de comandos:** `packetbl [-f config] [-p pidfile] [-q] [-F] [-d nivel] [-V] [-h]`.
  `-F` lo mantiene en primer plano (la unidad usa `Type=simple`); `-d` también y muestra
  depuración. Las opciones extra van en `OPTIONS` de `/etc/default/packetbl`.
- **Estadísticas:** `packetbl_getstat` lee `/run/packetbl/packetbl.sock` (solo root; la unidad
  crea `/run/packetbl`).
- **fail2ban:** `jail.d/packetbl.conf` agrega la acción `tlaniarbl` a la jaula `asterisk` de
  `tlania-security` sin cambiar su bloqueo; `/usr/libexec/packetbl-rbl-report` (curl, solo
  https, argumentos validados) informa la dirección a la RBL que configure el administrador (apagado por omisión). El paquete
  Debian ya no toca `jail.local` (el bloque `#START packetbl` solo existía en instalaciones anteriores basadas en RPM).
- **Correcciones en C:** el límite de hilos se aplica siempre, firma correcta de `pthread`,
  socket de estadísticas en `/run/packetbl` y verificación de IPv4.

**Pruebas:** `./configure --with-cache --with-stats && make && make check`. `make check` ejecuta
`tests/`: pruebas unitarias en C de `pbl_core.c` y comprobaciones del archivo nft (y una carga
real con `unshare -rn nft -f` si está disponible) y de
`packetbl-rbl-report`. La capa de docker `emailmodule` (con `compose.security.yaml`) instala
el RPM sobre la imagen de `agendamodule`, que ya incluye `security`.

Paquete Debian (rama `debian13`)
----

En Debian 13 el componente se publica como el paquete `tlania-packetbl` (`amd64`, versión
`1.0.9`, que continúa la numeración del RPM 1.0-8). El directorio `debian/` vive junto al código
(formato `3.0 (native)`).

- **Compilación:** `dh_auto_configure` (`--with-cache --with-stats`) y `dh_auto_build` usan los
  archivos de autotools del repositorio con las banderas de endurecimiento de `dpkg-buildflags`,
  sin código específico de CPU (base x86-64); `dh_auto_test` ejecuta `make check` (el antiguo
  `%check`).
- **Archivos de configuración** (conffiles): `/etc/packetbl/packetbl.conf`,
  `/etc/default/packetbl` (antes `/etc/sysconfig/packetbl`), `/etc/fail2ban/action.d/tlaniarbl.conf`
  y `/etc/fail2ban/jail.d/packetbl.conf`. Los valores por defecto ya traen apagado el RBL antiguo
  y sin archivo PID, así que el paquete no edita ningún archivo al instalar.
- **Servicios:** `dh_installsystemd` habilita, inicia y reinicia `packetbl.service`; fail2ban se
  recarga con `deb-systemd-invoke` al instalar y al quitar.

Construcción e instalación (necesita `tlania-security`):

    sudo apt-get build-dep ./
    dpkg-buildpackage -us -uc -b
    sudo apt-get install ../tlania-packetbl_1.0.9_amd64.deb

**Pruebas de empaquetado:** `TLANIA_DEB_DIR=.. bash tests/check_deb.sh` revisa el `.deb`
construido (campos de control, contenido, conffiles, scripts del mantenedor, endurecimiento) y los
archivos de la unidad, de fail2ban y de compilación. La CI (`.github/workflows/deb13.yml`)
construye, pasa lintian y corre las pruebas en `debian:13`; el paquete no se instala en la CI
porque sus dependencias vienen de repositorios que el flujo no clona (`.github/ci/noinstall`).

License
----

GPLv2 or Later (ver el archivo `LICENSE`).

Créditos y licencia
----

Tlania está basada en [Issabel](https://www.issabel.org/) y es software de código abierto. Este repositorio conserva las licencias y los avisos de copyright del software original (ver el archivo `LICENSE`, la etiqueta `License` del paquete y las cabeceras de cada archivo).

La modernización de esta versión (AlmaLinux 10, PHP 8.5, Asterisk 24 y MariaDB 11.8) fue realizada por **Evert Daniel Romero Garrido** ([taniapbx@gmail.com](mailto:taniapbx@gmail.com)).
