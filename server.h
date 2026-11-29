#ifndef SERVER_H
#define SERVER_H

#include <sys/types.h>
#include <fcntl.h>
#include <time.h>
#include <sys/epoll.h>

#define PORT 8080
#define MAX_CLIENTS 10 // how many completed tcp handshakes kernel can hold in line before we call accept
#define BUFFER_SIZE 1024
#define IP "127.0.0.1"
#define MAX_CONNECTIONS 1024 //total number of active connections the server can handle at once, including both active and idle connections
#define MAX_EVENTS 10 // maximum number of events that can be returned by epoll_wait in a single call, representing the maximum number of file descriptors that can be processed at once
// each file descriptor can represent a client connection, a listening socket, or any other type of file descriptor that the server is monitoring for events
typedef struct ClientConnection {
    int fd; // file descriptor for the client socket
    time_t last_active; // timestamp of the last activity from the client
    ssize_t bytes_read; // number of bytes read from the client
    char buffer[BUFFER_SIZE]; // buffer to store incoming data from the client
} ClientConnection;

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

void free_headers(Header *header);
int parse_request(char *buffer, Request *request, ssize_t bytes_read);

#endif // SERVER_H
