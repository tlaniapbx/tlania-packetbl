#include "packetbl.h"
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>


#ifdef USE_SOCKSTAT
int main(int argc, char **argv) {
	struct sockaddr_un sockinfo;
	char *socketpath = SOCKSTAT_PATH;
	char buf[1024];
	int sockfd;
	int connectret;
	ssize_t readret;

	/* Procesar los argumentos de la línea de comandos, si los hay. */
	if (argc > 1) {
		if (argv[1] != NULL) {
			socketpath = argv[1];
		}
	}

	/* Crear un socket de dominio UNIX. */
	sockfd = socket(PF_UNIX, SOCK_STREAM, 0);
	if (sockfd < 0) {
		perror("socket");
		exit(EXIT_FAILURE);
	}

	/* Conectar a nuestro socket predeterminado. */
	memset(&sockinfo, 0, sizeof(sockinfo));
	sockinfo.sun_family = AF_UNIX;
	if (strlen(socketpath) >= sizeof(sockinfo.sun_path)) {
		fprintf(stderr, "Socket path too long: %s\n", socketpath);
		exit(EXIT_FAILURE);
	}
	strcpy(sockinfo.sun_path, socketpath);

	connectret = connect(sockfd, (struct sockaddr *) &sockinfo, sizeof(sockinfo));
	if (connectret < 0) {
		perror("connect");
		exit(EXIT_FAILURE);
	}

	/* Leer todos los datos disponibles. */
	while (1) {
		readret = read(sockfd, buf, sizeof(buf));
		if (readret <= 0) break;
		if (fwrite(buf, 1, (size_t)readret, stdout) != (size_t)readret) break;
	}

	/* ¡Listo! */
	close(sockfd);

	return 0;
}

#else
int main(void) {
	fprintf(stderr, "PacketBL was not compiled with socket statistics support!\n");
	return 1;
}
#endif

