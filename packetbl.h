#ifndef LOCAL_PACKETBL_H
#  define LOCAL_PACKETBL_H

#  ifdef HAVE_CONFIG_H
#    include "config.h"
#  endif

#  ifdef USE_SOCKSTAT
#    ifndef SOCKSTAT_PATH
/* /run/packetbl is created by the systemd unit (RuntimeDirectory=packetbl). */
#      define SOCKSTAT_PATH "/run/packetbl/packetbl.sock"
#    endif
#  endif

#endif
