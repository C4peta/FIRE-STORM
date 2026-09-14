/*
 * Operation FIRE STORM
 * ---------------------
 *
 * This program:
 *   1. Scans the incoming byte stream for CTFS marked packets.
 *   2. Extracts their payloads and reassembles them in sequence order
 *   3. Forwards every other byte of traffic, untouched and in order to
 *      TCP port 5744.
 *
 * Protocol layout:
 *
 *   offset  size  field
 *   ------  ----  -----------------------------------------------------
 *        0     4  marker       ASCII "CTFS"
 *        4     2  sequence     uint16, network byte order
 *        6     2  length       uint16, network byte order (payload size)
 *        8     8  reserved     unused by this implementation
 *       16   len  payload      `length` bytes of document data
 *
 * Everything on wire size of a CTFS packet is therefore 16 + length bytes.
 * Everything that is not part of a recognised CTFS packet is treated as
 * ordinary traffic and forwarded unmodified.
 */

#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define LISTEN_PORT   5733
#define FORWARD_PORT  5744
#define FORWARD_HOST  "127.0.0.1"

#define MARKER        "CTFS"
#define MARKER_LEN    4
#define SEQ_LEN       2
#define LENGTH_LEN    2
#define RESERVED_LEN  8
#define HEADER_LEN    (MARKER_LEN + SEQ_LEN + LENGTH_LEN + RESERVED_LEN) /* 16 */

#define MAX_SEQ       65536
#define READ_CHUNK    65536
#define OUTPUT_FILE   "output.pdf"

typedef struct {
    uint8_t *data;
    size_t   len;
    bool     present;
} chunk_t;

static chunk_t chunks[MAX_SEQ];
static int max_seq_seen = -1;

static void store_chunk(uint16_t seq, const uint8_t *payload, size_t len) {
    if (chunks[seq].present) {
        free(chunks[seq].data);
    }
    chunks[seq].data = malloc(len ? len : 1);
    if (!chunks[seq].data) {
        perror("malloc");
        return;
    }
    memcpy(chunks[seq].data, payload, len);
    chunks[seq].len = len;
    chunks[seq].present = true;
    if ((int)seq > max_seq_seen) {
        max_seq_seen = (int)seq;
    }
}

static void write_document(void) {
    if (max_seq_seen < 0) {
        fprintf(stderr, "[fire-storm] no CTFS payload captured this connection\n");
        return;
    }

    FILE *f = fopen(OUTPUT_FILE, "wb");
    if (!f) {
        perror("fopen");
        return;
    }

    size_t total = 0;
    for (int i = 0; i <= max_seq_seen; i++) {
        if (!chunks[i].present) {
            fprintf(stderr, "[fire-storm] warning: missing sequence %d in reassembly\n", i);
            continue;
        }
        fwrite(chunks[i].data, 1, chunks[i].len, f);
        total += chunks[i].len;
    }
    fclose(f);
    fprintf(stderr, "[fire-storm] wrote %zu bytes across %d fragment(s) to %s\n",
            total, max_seq_seen + 1, OUTPUT_FILE);
}

static void reset_chunks(void) {
    for (int i = 0; i <= max_seq_seen; i++) {
        if (chunks[i].present) {
            free(chunks[i].data);
            chunks[i].data = NULL;
            chunks[i].present = false;
            chunks[i].len = 0;
        }
    }
    max_seq_seen = -1;
}

/* Writing the full buffer and handling short writes. Returns 0 on success. */
static int send_all(int fd, const uint8_t *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            perror("send");
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

static int connect_forwarder(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("socket (forwarder)");
        return -1;
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(FORWARD_PORT);
    if (inet_pton(AF_INET, FORWARD_HOST, &addr.sin_addr) != 1) {
        fprintf(stderr, "[fire-storm] invalid forward host\n");
        close(fd);
        return -1;
    }

    /* The receiver may not be listening the instant we accept a client, so
     * please retry briefly before giving up. */
    for (int attempt = 0; attempt < 100; attempt++) {
        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            return fd;
        }
        struct timespec ts = {.tv_sec = 0, .tv_nsec = 20 * 1000 * 1000};
        nanosleep(&ts, NULL);
    }

    perror("connect (forwarder)");
    close(fd);
    return -1;
}

static int make_listener(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("socket (listener)");
        return -1;
    }

    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(LISTEN_PORT);
    addr.sin_addr.s_addr = INADDR_ANY;

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(fd);
        return -1;
    }

    if (listen(fd, 16) < 0) {
        perror("listen");
        close(fd);
        return -1;
    }

    return fd;
}

/* Finding the first occurrence of MARKER in buf[0..len). Returns index or -1. */
static ssize_t find_marker(const uint8_t *buf, size_t len) {
    if (len < MARKER_LEN) return -1;
    for (size_t i = 0; i + MARKER_LEN <= len; i++) {
        if (memcmp(buf + i, MARKER, MARKER_LEN) == 0) {
            return (ssize_t)i;
        }
    }
    return -1;
}

static void handle_connection(int client_fd) {
    int forward_fd = connect_forwarder();
    if (forward_fd < 0) {
        fprintf(stderr, "[fire-storm] could not connect to forwarder, aborting connection\n");
        close(client_fd);
        return;
    }

    size_t cap = (size_t)READ_CHUNK * 2;
    uint8_t *buf = malloc(cap);
    size_t start = 0; /* index of first unconsumed byte */
    size_t len = 0;   /* number of valid and unconsumed bytes starting at 'start' */

    for (;;) {
        if (start > cap / 2) {
            memmove(buf, buf + start, len);
            start = 0;
        }
        
        if (start + len + READ_CHUNK > cap) {
            cap = (start + len + READ_CHUNK) * 2;
            uint8_t *nb = realloc(buf, cap);
            if (!nb) {
                perror("realloc");
                break;
            }
            buf = nb;
        }

        ssize_t n = recv(client_fd, buf + start + len, READ_CHUNK, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            perror("recv");
            break;
        }
        bool eof = (n == 0);
        len += (size_t)n;

        /* Processing the buffer. */
        for (;;) {
            ssize_t rel = find_marker(buf + start, len);
            if (rel < 0) {
                
                size_t hold_back = eof ? 0 : (MARKER_LEN - 1);
                size_t safe = (len > hold_back) ? (len - hold_back) : 0;
                if (safe > 0) {
                    if (send_all(forward_fd, buf + start, safe) != 0) goto done;
                    start += safe;
                    len -= safe;
                }
                break;
            }

            /* Forwarding the ordinary traffic preceding the marker. */
            if (rel > 0) {
                if (send_all(forward_fd, buf + start, (size_t)rel) != 0) goto done;
                start += (size_t)rel;
                len -= (size_t)rel;
            }

            if (len < HEADER_LEN) {
                if (eof) {
                    if (len > 0) send_all(forward_fd, buf + start, len);
                    start += len;
                    len = 0;
                }
                break; 
            }

            uint16_t seq  = ((uint16_t)buf[start + MARKER_LEN]     << 8) |
                              (uint16_t)buf[start + MARKER_LEN + 1];
            uint16_t plen = ((uint16_t)buf[start + MARKER_LEN + SEQ_LEN]     << 8) |
                              (uint16_t)buf[start + MARKER_LEN + SEQ_LEN + 1];
            size_t total_pkt = HEADER_LEN + (size_t)plen;

            if (len < total_pkt) {
                if (eof) {
                    if (len > 0) send_all(forward_fd, buf + start, len);
                    start += len;
                    len = 0;
                }
                break; 
            }

            store_chunk(seq, buf + start + HEADER_LEN, plen);
            start += total_pkt;
            len -= total_pkt;
            /* Looping again in case another marker is already buffered. */
        }

        if (eof) break;
    }

done:
    free(buf);
    close(forward_fd);
    close(client_fd);

    write_document();
    reset_chunks();
}

static volatile sig_atomic_t running = 1;
static void on_sigint(int sig) { (void)sig; running = 0; }

int main(void) {
    signal(SIGINT, on_sigint);
    signal(SIGPIPE, SIG_IGN);

    int listen_fd = make_listener();
    if (listen_fd < 0) {
        return 1;
    }

    fprintf(stderr, "[fire-storm] listening on port %d, forwarding to %s:%d\n",
            LISTEN_PORT, FORWARD_HOST, FORWARD_PORT);

    while (running) {
        struct sockaddr_in peer;
        socklen_t peer_len = sizeof(peer);
        int client_fd = accept(listen_fd, (struct sockaddr *)&peer, &peer_len);
        if (client_fd < 0) {
            if (errno == EINTR) continue;
            perror("accept");
            break;
        }

        int one = 1;
        setsockopt(client_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

        fprintf(stderr, "[fire-storm] connection from %s:%d\n",
                inet_ntoa(peer.sin_addr), ntohs(peer.sin_port));

        handle_connection(client_fd);
    }

    close(listen_fd);
    return 0;
}
