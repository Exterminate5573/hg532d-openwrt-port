#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <mtd/mtd-user.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static void notify(const char *ip, int port, const char *msg)
{
	int s;
	struct sockaddr_in sa;
	char req[512];
	if (!ip || port <= 0)
		return;
	s = socket(AF_INET, SOCK_STREAM, 0);
	if (s < 0)
		return;
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons(port);
	if (inet_pton(AF_INET, ip, &sa.sin_addr) != 1) {
		close(s);
		return;
	}
	if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
		snprintf(req, sizeof(req),
			"GET /%s HTTP/1.0\r\nHost: %s\r\n\r\n", msg, ip);
		(void)write(s, req, strlen(req));
		usleep(100000);
	}
	close(s);
}

static uint32_t crc32_buf(const unsigned char *p, size_t n)
{
	uint32_t crc = 0xffffffffu;
	size_t i;
	int k;
	for (i = 0; i < n; i++) {
		crc ^= p[i];
		for (k = 0; k < 8; k++)
			crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1u)));
	}
	return crc ^ 0xffffffffu;
}

static int erase_range(int fd, off_t start, size_t len, unsigned int eb)
{
	size_t done = 0;
	while (done < len) {
		struct erase_info_user e;
		size_t step = eb;
		if (len - done < step)
			step = len - done;
		e.start = (uint32_t)(start + done);
		e.length = (uint32_t)step;
		if (ioctl(fd, MEMERASE, &e) < 0) {
			fprintf(stderr, "MEMERASE 0x%x len 0x%x failed: %s\n",
				e.start, e.length, strerror(errno));
			return -1;
		}
		done += step;
	}
	return 0;
}

int main(int argc, char **argv)
{
	const char *dev, *path;
	off_t offset;
	unsigned int eb = 4096;
	int fd, ffd;
	struct stat st;
	unsigned char *buf;
	size_t len, off;
	int do_verify = 0;
	const char *cb_ip = NULL;
	int cb_port = 0;
	int do_reboot = 0;

	if (argc < 4) {
		fprintf(stderr, "usage: %s <mtdchar> <offset> <file> [erasesize] [verify] [cb_ip] [cb_port] [reboot]\n", argv[0]);
		return 2;
	}
	dev = argv[1];
	offset = strtoull(argv[2], NULL, 0);
	path = argv[3];
	if (argc > 4)
		eb = (unsigned int)strtoul(argv[4], NULL, 0);
	if (argc > 5 && strcmp(argv[5], "verify") == 0)
		do_verify = 1;
	if (argc > 6)
		cb_ip = argv[6];
	if (argc > 7)
		cb_port = atoi(argv[7]);
	if (argc > 8 && strcmp(argv[8], "reboot") == 0)
		do_reboot = 1;

	ffd = open(path, O_RDONLY);
	if (ffd < 0) {
		fprintf(stderr, "open %s: %s\n", path, strerror(errno));
		return 1;
	}
	if (fstat(ffd, &st) < 0) {
		fprintf(stderr, "fstat %s: %s\n", path, strerror(errno));
		return 1;
	}
	len = (size_t)st.st_size;
	if (len == 0) {
		fprintf(stderr, "%s is empty\n", path);
		return 1;
	}
	buf = malloc(len);
	if (!buf) {
		fprintf(stderr, "malloc %zu failed\n", len);
		return 1;
	}
	off = 0;
	while (off < len) {
		ssize_t n = read(ffd, buf + off, len - off);
		if (n <= 0) {
			fprintf(stderr, "read %s failed\n", path);
			return 1;
		}
		off += (size_t)n;
	}
	close(ffd);

	fprintf(stderr, "input crc32=0x%08x len=0x%zx\n",
		crc32_buf(buf, len), len);

	fd = open(dev, O_RDWR);
	if (fd < 0) {
		fprintf(stderr, "open %s: %s\n", dev, strerror(errno));
		return 1;
	}

	{
		size_t erase_len = (len + eb - 1) & ~((size_t)eb - 1);
		fprintf(stderr, "erasing %s @ 0x%llx len 0x%zx\n",
			dev, (unsigned long long)offset, erase_len);
		if (erase_range(fd, offset, erase_len, eb) < 0)
			return 1;
	}

	if (lseek(fd, offset, SEEK_SET) != offset) {
		fprintf(stderr, "lseek 0x%llx failed: %s\n",
			(unsigned long long)offset, strerror(errno));
		return 1;
	}
	off = 0;
	while (off < len) {
		ssize_t n = write(fd, buf + off, len - off);
		if (n <= 0) {
			fprintf(stderr, "write failed at 0x%zx: %s\n", off, strerror(errno));
			return 1;
		}
		off += (size_t)n;
	}
	fsync(fd);
	fprintf(stderr, "wrote 0x%zx bytes\n", len);

	if (do_verify) {
		unsigned char *vbuf = malloc(len);
		if (!vbuf)
			return 1;
		if (lseek(fd, offset, SEEK_SET) != offset) {
			fprintf(stderr, "lseek for verify failed\n");
			return 1;
		}
		off = 0;
		while (off < len) {
			ssize_t n = read(fd, vbuf + off, len - off);
			if (n <= 0) {
				fprintf(stderr, "verify read failed at 0x%zx\n", off);
				return 1;
			}
			off += (size_t)n;
		}
		if (memcmp(buf, vbuf, len) != 0) {
			for (off = 0; off < len; off++) {
				if (buf[off] != vbuf[off]) {
					fprintf(stderr, "verify mismatch at 0x%zx: wrote %02x read %02x\n",
						off, buf[off], vbuf[off]);
					break;
				}
			}
			notify(cb_ip, cb_port, "FLASH_FAIL");
			return 1;
		}
		fprintf(stderr, "verify OK\n");
	}
	close(fd);
	notify(cb_ip, cb_port, "FLASH_OK");
	if (do_reboot) {
		sync();
		fprintf(stderr, "rebooting\n");
		sleep(1);
		reboot(RB_AUTOBOOT);
	}
	return 0;
}
