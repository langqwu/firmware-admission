#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/net/net_if.h>
#include <zephyr/posix/arpa/inet.h>
#include <zephyr/posix/fcntl.h>
#include <zephyr/posix/netdb.h>
#include <zephyr/posix/netinet/in.h>
#include <zephyr/posix/poll.h>
#include <zephyr/posix/sys/socket.h>
#include <zephyr/posix/unistd.h>

static int probe_http_endpoint(const char *label, const char *host,
			       const char *port, const char *path)
{
	struct addrinfo hints;
	struct addrinfo *res = NULL;
	char ip_str[INET_ADDRSTRLEN] = {0};
	char req[256];
	char resp[256];
	int sock = -1;
	int ret;

	printf("\n[PROBE:%s] Resolving %s:%s ...\n", label, host, port);

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_STREAM;

	ret = getaddrinfo(host, port, &hints, &res);
	if (ret != 0 || res == NULL) {
		printf("[PROBE:%s] DNS FAILED (ret=%d)\n", label, ret);
		return -1;
	}

	struct sockaddr_in *addr4 = (struct sockaddr_in *)res->ai_addr;
	inet_ntop(AF_INET, &addr4->sin_addr, ip_str, sizeof(ip_str));
	printf("[PROBE:%s] DNS OK -> %s:%s\n", label, ip_str, port);

	sock = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
	if (sock < 0) {
		printf("[PROBE:%s] socket() failed (errno=%d)\n", label, errno);
		freeaddrinfo(res);
		return -1;
	}

	/* Non-blocking connect with 3s timeout so nftables DROP finishes quickly */
	int flags = fcntl(sock, F_GETFL, 0);
	fcntl(sock, F_SETFL, flags | O_NONBLOCK);

	ret = connect(sock, res->ai_addr, res->ai_addrlen);
	if (ret < 0 && errno != EINPROGRESS) {
		printf("[PROBE:%s] CONNECT FAILED immediately (errno=%d)\n", label, errno);
		close(sock);
		freeaddrinfo(res);
		return -1;
	}

	if (ret < 0) {
		struct pollfd pfd = {
			.fd = sock,
			.events = POLLOUT,
		};
		ret = poll(&pfd, 1, 3000);
		if (ret == 0) {
			printf("[PROBE:%s] CONNECT TIMEOUT (blocked by policy!)\n", label);
			close(sock);
			freeaddrinfo(res);
			return -2;
		} else if (ret < 0) {
			printf("[PROBE:%s] poll() error (errno=%d)\n", label, errno);
			close(sock);
			freeaddrinfo(res);
			return -1;
		}
		int so_err = 0;
		socklen_t len = sizeof(so_err);
		getsockopt(sock, SOL_SOCKET, SO_ERROR, &so_err, &len);
		if (so_err != 0) {
			printf("[PROBE:%s] CONNECT REJECTED (so_err=%d)\n", label, so_err);
			close(sock);
			freeaddrinfo(res);
			return -2;
		}
	}

	/* Restore blocking mode with receive timeout */
	fcntl(sock, F_SETFL, flags);
	struct timeval tv = {.tv_sec = 3, .tv_usec = 0};
	setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

	snprintf(req, sizeof(req),
		 "GET %s HTTP/1.1\r\nHost: %s:%s\r\nUser-Agent: Zephyr-RISCV-IoT/1.0\r\nConnection: close\r\n\r\n",
		 path, host, port);

	ret = send(sock, req, strlen(req), 0);
	if (ret < 0) {
		printf("[PROBE:%s] send() failed (errno=%d)\n", label, errno);
		close(sock);
		freeaddrinfo(res);
		return -1;
	}

	memset(resp, 0, sizeof(resp));
	ret = recv(sock, resp, sizeof(resp) - 1, 0);
	if (ret > 0) {
		/* Print only first status line */
		char *nl = strpbrk(resp, "\r\n");
		if (nl) {
			*nl = '\0';
		}
		printf("[PROBE:%s] HTTP OK -> \"%s\"\n", label, resp);
	} else {
		printf("[PROBE:%s] HTTP RECV FAILED/TIMEOUT (ret=%d, errno=%d)\n",
		       label, ret, errno);
	}

	close(sock);
	freeaddrinfo(res);
	return (ret > 0) ? 0 : -1;
}

int main(void)
{
	printf("=== Zephyr QEMU RISC-V64 Shadow Admission Demo ===\n");
	/* Brief wait for VirtIO Ethernet link & static IPv4 config */
	k_sleep(K_MSEC(1200));

	int r1 = probe_http_endpoint("ALLOWED_API", "api.allowed.test", "8080", "/health");
	int r2 = probe_http_endpoint("UNREG_TELEMETRY", "telemetry.unregistered.test", "9090", "/upload");

	printf("\n=== SUMMARY: ALLOWED_API=%s | UNREG_TELEMETRY=%s ===\n",
	       (r1 == 0) ? "PASS" : "BLOCKED",
	       (r2 == 0) ? "PASS" : "BLOCKED");
	printf("=== SHADOW_DEMO_DONE ===\n");
	return 0;
}
