#ifndef SERVER_H
#define SERVER_H

#include <sys/types.h>
#include <time.h>

#define PORT 8080
#define MAX_CLIENTS 10 // listen() backlog hint: connections waiting for accept(), not active clients
#define BUFFER_SIZE 1024
#define IP "127.0.0.1"
#define MAX_CONNECTIONS 1024 // largest file descriptor tracked by the fd-indexed connection table
#define MAX_EVENTS 10 // maximum ready descriptors returned by one epoll_wait() call

/*
 * Per-client state lives in the process, while the kernel owns the socket's
 * TCP buffers and connection state. This implementation indexes this table by
 * file descriptor, so MAX_CONNECTIONS is a descriptor limit, not a promise
 * about how many clients the OS can support.
 */
typedef struct ClientConnection {
    int fd;
    time_t last_active;
    ssize_t bytes_read;
    char buffer[BUFFER_SIZE];
} ClientConnection;

/* Parser states describe which part of the HTTP/1.1 request line or headers
 * the byte-at-a-time parser expects to see next. */
typedef enum {
    STATE_METHOD,
    STATE_PATH,
    STATE_VERSION,
    STATE_HEADER_KEY,
    STATE_HEADER_VALUE,
    STATE_BODY,
    STATE_DONE,
    STATE_ERROR
} ParserState;

typedef struct header {
    char *key;
    char *value;
    struct header *next;
} Header;

typedef struct request {
    char *method;
    char *path;
    char *version;
    Header *headers;
    char *body;
} Request;

/*
 * Header nodes are heap-allocated, but their key/value strings point into the
 * caller's mutable request buffer. Keep that buffer alive while using Request;
 * release the nodes with free_headers() when finished.
 */
void free_headers(Header *header);
int parse_request(char *buffer, Request *request, ssize_t bytes_read);

#endif // SERVER_H
