#include "server.h"
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/epoll.h>
#include <unistd.h>
#include <string.h>
#include <strings.h>
#include <limits.h>
#include <signal.h>
#include <fcntl.h>
#include <errno.h>

#define IDLE_TIMEOUT_SECONDS 5

/*
 * Request parsing allocates one linked-list node per header. The strings
 * themselves are not separate allocations: they point into the request buffer.
 */
void free_headers(Header *header)
{
    while (header != NULL)
    {
        Header *next = header->next;
        free(header);
        header = next;
    }
}

/*
 * TCP is a byte stream, so one read() is not guaranteed to contain one whole
 * HTTP request. This first-pass check tells the event loop whether to wait for
 * more bytes, parse the request, or reject it when its framing is invalid.
 */
static int request_is_complete(const char *buffer, ssize_t bytes_read)
{
    const char *header_end = strstr(buffer, "\r\n\r\n"); // locate the end of the HTTP headers, indicated by a double CRLF sequence
    if (header_end == NULL)
    {
        return 1; // return 1 to indicate that the headers are incomplete and we need to read more data
    }

    ssize_t header_end_offset = (ssize_t)(header_end - buffer); // calculate the exact byte offset where the headers end

    if (header_end_offset + 2 >= BUFFER_SIZE)
    {
        return -1; // return -1 to indicate an error, as the headers exceed our maximum allowed buffer size, preventing overflow
    }

    char header_copy[BUFFER_SIZE]; // create a local copy of the headers to safely modify and parse without altering the raw buffer

    memcpy(header_copy, buffer, (size_t)header_end_offset + 2);
    header_copy[header_end_offset + 2] = '\0'; // safely null-terminate the copied headers string

    long content_length = 0;    // variable to store the parsed Content-Length value
    int saw_content_length = 0; // flag to indicate whether a valid Content-Length header was found

    char *line = header_copy;               // pointer used to iterate through each line of the headers
    const char *cl_key = "Content-Length:"; // define the target header key we are looking for
    size_t cl_key_len = strlen(cl_key);     // precompute the length of the target header key to avoid repeated calculations

    while (*line != '\0')
    {
        char *line_end = strstr(line, "\r\n"); // find the CRLF sequence that marks the end of the current header line
        if (line_end == NULL)
        {
            break; // stop parsing if no valid line ending is found, preventing out-of-bounds memory reads
        }

        size_t line_length = (size_t)(line_end - line); // calculate the length of the entire current header line

        // check if the line is long enough to contain the key, and use case-insensitive comparison to prevent request smuggling
        if (line_length >= cl_key_len && strncasecmp(line, cl_key, cl_key_len) == 0)
        {
            char *value = line + cl_key_len; // advance the pointer past the "Content-Length:" key to begin reading the value

            // safely skip any leading spaces or tabs before the actual numeric value begins
            while (value < line_end && (*value == ' ' || *value == '\t'))
            {
                value++;
            }

            char *end = NULL;                             // pointer to store the location where strtol stops parsing
            long parsed_length = strtol(value, &end, 10); // convert the extracted string value into a base-10 long integer

            // validate that strtol consumed valid digits, did not overflow, and stopped at a valid HTTP whitespace or carriage return
            if (end == value || (end != line_end && *end != ' ' && *end != '\t' && *end != '\r') || parsed_length < 0 || parsed_length > INT_MAX)
            {
                return -1; // return -1 indicating a malformed Content-Length value, neutralizing potential desync attacks
            }

            content_length = parsed_length; // assign the safely parsed integer to our content_length tracker
            saw_content_length = 1;         // flip the flag to indicate we successfully located and processed the Content-Length
        }

        line = line_end + 2; // advance the line pointer past the \r\n to begin evaluating the next header
    }

    if (!saw_content_length)
    {
        return 0; // return 0 (complete) if there is no Content-Length, implying a request (like GET) with no body
    }

    // calculate total expected bytes (headers + double CRLF + body) and check if we have received everything over the socket
    if (bytes_read < header_end_offset + 4 + content_length)
    {
        return 1; // return 1 (incomplete) if we haven't received the full body yet
    }
    else
    {
        return 0; // return 0 (complete) if we have received the full body as indicated by Content-Length
    }
}

int parse_request(char *buffer, Request *request, ssize_t bytes_read)
{
    /*
     * The input is parsed in place: spaces, colons, and CRLF delimiters become
     * '\0', so request fields can point into the buffer instead of being copied.
     * Call this only after request_is_complete() says all framed bytes arrived.
     */
    request->headers = NULL;
    char *start = buffer;             // pointer to the start of the buffer, which contains the raw HTTP request data
    char c;                           // character variable to store the current character from the buffer
    ParserState state = STATE_METHOD; // set the initial state of the parser to STATE_METHOD, indicating that we are expecting to parse the HTTP method first
    int content_length = 0;           // variable to store the Content-Length value, initialized to 0
    int body_bytes_read = 0;          // variable to keep track of the number of bytes read for the body, initialized to 0
    int has_length = 0;               // Content-Length is the supported request-body framing mechanism here.
    int header_count = 0;             // keep the number of headers small so one request cannot exhaust memory
    const int MAX_HEADERS = 16;
    /*
     * `start` marks the first byte of the token being accumulated. State
     * transitions happen at protocol delimiters, not at read() boundaries:
     * the TCP stack may deliver any portion of the request in one read.
     */
    for (int i = 0; i < bytes_read; i++)
    {                  // iterate through each character in the buffer, which contains the raw HTTP request data received from the client
        c = buffer[i]; // get the current character from the buffer
        switch (state)
        { // switch statement to handle different parsing states based on the current state of the parser
        case STATE_METHOD:
            if (c == ' ')
            {
                buffer[i] = '\0';        // replace the space character with a null terminator to mark the end of the current token (e.g., method, path, version)
                request->method = start; // set the method field of the request structure to point to the start of the buffer, which now contains the HTTP method string
                // validate method token early to reject unsupported methods
                if (!(strcmp(request->method, "GET") == 0 || strcmp(request->method, "POST") == 0))
                {
                    state = STATE_ERROR; // unsupported method
                }
                else
                {
                    start = buffer + i + 1; // update the start pointer to point to the character after the space, which is the beginning of the requested path
                    state = STATE_PATH;     // transition to the STATE_PATH state to parse the requested path next
                }
            }
            break;

        case STATE_PATH:
            if (c == ' ')
            {
                buffer[i] = '\0';      // replace the space character with a null terminator to mark the end of the current token (e.g., method, path, version)
                request->path = start; // set the path field of the request structure to point to the start of the buffer, which now contains the requested path string
                if (request->path[0] != '/')
                {                        // validate that the path starts with a forward slash, which is required for valid HTTP requests
                    state = STATE_ERROR; // invalid path
                }
                else
                {
                    state = STATE_VERSION;  // transition to the STATE_VERSION state to parse the HTTP version next
                    start = buffer + i + 1; // update the start pointer to point to the character after the space, which is the beginning of the HTTP version
                }
            }
            break;
        case STATE_VERSION: {
            char next_char; // declare a variable to hold the next character in the buffer for checking the end of the line
            if (i + 1 < bytes_read)
            {                              // check if the next character index is within the bounds of the buffer to avoid accessing out-of-bounds memory
                next_char = buffer[i + 1]; // get the next character in the buffer to check for the end of the line
            }
            else
            {
                next_char = '\0'; // if the next character index is out of bounds, set next_char to a null character to avoid undefined behavior
            }
            if (c == '\r' && next_char == '\n')
            {                                        // check if the current character is a carriage return and the next character is a newline, indicating the end of the
                buffer[i] = '\0';                    // replace the carriage return character with a null terminator to mark the end of the current token (e.g., method, path, version)
                printf("HTTP Version: %s\n", start); // print the parsed HTTP version to the console for debugging purposes
                if (strcmp(start, "HTTP/1.1") != 0)
                {                        // validate that the HTTP version is "HTTP/1.1", which is required for valid HTTP requests
                    state = STATE_ERROR; // invalid HTTP version
                    break;
                }
                else
                {
                    state = STATE_HEADER_KEY; // transition to the STATE_HEADER_KEY state to parse the header key next
                    request->version = start; // set the version field of the request structure to point to the start of the buffer, which now contains the HTTP version string
                    i = i + 1;                // increment the index to skip over the newline character, as it has already been processed in the state transition
                    start = buffer + i + 1;   // update the start pointer to point to the character after the CRLF sequence, which is the beginning of the header key
                    buffer[i] = '\0';         // replace the carriage return character with a null terminator to mark the end of the current token (e.g., method, path, version)
                }
            }
            break;
        }

        case STATE_HEADER_KEY:
            if (c == ':')
            {
                if (header_count >= MAX_HEADERS)
                {
                    state = STATE_ERROR;
                    break;
                }
                buffer[i] = '\0';                            // replace the colon character with a null terminator to mark the end of the header key
                Header *new_header = malloc(sizeof(Header)); // allocate memory for a new Header structure to store the parsed header key-value pair
                if (new_header == NULL)
                {
                    state = STATE_ERROR;
                    break;
                }
                new_header->key = start;             // set the key field of the new Header structure to point to the start of the buffer, which now contains the header key string
                new_header->next = request->headers; // link the new Header structure to the existing
                request->headers = new_header;       // update the headers pointer in the request structure to point to the new Header structure, effectively adding it to the front of the linked list of headers
                header_count++;                      // count this header before moving on to the value
                state = STATE_HEADER_VALUE;          // transition to the STATE_HEADER_VALUE state to parse the header value next
                start = buffer + i + 2;              // update the start pointer to point to the character after the colon, which is the beginning of the header value
            }

            else if (c == '\r' && i + 1 < bytes_read && buffer[i + 1] == '\n' && (buffer + i) == start)
            { // check if the current character is a carriage return and the next character is a newline, indicating the end of the headers section
                //"I'm standing at the beginning of the token, and the very next thing I see is \r\n" can only be true
                // if there was nothing between the start of the token and the \r\n, because if there had been something there,
                // you wouldn't still be at the beginning, you'd have walked past it already.
                if (content_length == 0)
                {                           // check if the Content-Length header was not found, indicating that there is no body to read
                    buffer[i] = '\0';       // replace the carriage return character with a null terminator to mark the end of the headers section
                    request->body = NULL;   // set the body field of the request structure to NULL, indicating that there is no body
                    start = buffer + i + 2; // update the start pointer to point to the character after the CRLF sequence, which is the end of the request
                    state = STATE_DONE;     // transition to the STATE_DONE state to indicate that the request parsing is complete
                }
                else if (content_length > 0)
                {                           // check if the Content-Length header was found and has a positive value, indicating that there is a body to read
                    state = STATE_BODY;     // transition to the STATE_BODY state to indicate that the request parsing is complete
                    i = i + 1;              // increment the index to skip over the newline character, as it has already been processed in the state transition
                    start = buffer + i + 1; // update the start pointer to point to the character after the CRLF sequence, which is the beginning of the body (if any)
                    buffer[i] = '\0';       // replace the carriage return character
                }
                else
                {                        // if the Content-Length header was found but has a non-positive value, indicating an error in the request
                    state = STATE_ERROR; // transition to the STATE_ERROR state to indicate that there was an error during request parsing
                }
            }
            break;
        case STATE_HEADER_VALUE:
            if (i + 1 >= bytes_read)
            {                        // check if the next character index is within the bounds of the buffer to avoid accessing out-of-bounds memory
                state = STATE_ERROR; // transition to the STATE_ERROR state to indicate that there was an error during request parsing
                continue;            // skip the rest of the loop iteration and move to the next character in the buffer
            }
            else
            {
                if (i + 1 < bytes_read && c == '\r' && buffer[i + 1] == '\n')
                {                     // check if the current character is a carriage return and the next character is a newline, indicating the end of the header value
                    buffer[i] = '\0'; // replace the carriage return character with a null terminator
                    i = i + 1;        // increment the index to skip over the newline character, as it
                    if (request->headers->key && strcmp(request->headers->key, "Content-Length") == 0)
                    { // check if the current header key is "Content-Length"
                        if (has_length)
                        {                        // reject mixed framing and duplicate Content-Length headers
                            state = STATE_ERROR; // transition to the STATE_ERROR state to indicate that there was an error during request parsing
                            break;
                        }
                        char *end = NULL;
                        long parsed_length = strtol(start, &end, 10);
                        if (end == start || *end != '\0' || parsed_length < 0 || parsed_length > INT_MAX)
                        {
                            state = STATE_ERROR;
                            break;
                        }
                        content_length = (int)parsed_length; // only accept a clean nonnegative decimal length
                        has_length = 1;
                    }
                    if (request->headers->key && strcmp(request->headers->key, "Transfer-Encoding") == 0)
                    {                        // check if the current header key is "Transfer-Encoding"
                        state = STATE_ERROR; // reject Transfer-Encoding in phase 2 to avoid request smuggling ambiguity
                        break;
                    }
                    request->headers->value = start; // set the value field of the new Header structure to point to the start of the buffer, which now contains the header value string
                    state = STATE_HEADER_KEY;
                    start = buffer + i + 1; // update the start pointer to point to the character after the CRLF sequence, which is the beginning of the next header key (if any)
                }
            }
            break;

        case STATE_BODY:
            body_bytes_read++; // increment the count of bytes read for the body
            if (body_bytes_read >= content_length)
            {                           // check if the number of bytes read for the body is greater than or equal to the expected content length
                buffer[i + 1] = '\0';   // replace the current character with a null terminator to mark the end of the body
                request->body = start;  // set the body field of the request structure to point to the start of the buffer, which now contains the HTTP body string
                start = buffer + i + 1; // update the start pointer to point to the character after the body, which is the end of the request
                state = STATE_DONE;
            }
            else if (i == bytes_read - 1)
            {                                         // check if we have reached the end of the buffer and still haven't read the entire body
                printf("Incomplete body received\n"); // print a message to the console for debugging purposes
                state = STATE_ERROR;                  // transition to the STATE_ERROR state to indicate that there was an error
            }
            break;

        case STATE_DONE:
            return 0; // return 0 to indicate successful parsing of the request
            break;
        case STATE_ERROR:
            return -1; // return -1 to indicate an error during request parsing
            break;

        default:
            return -1; // return -1 to indicate an error during request parsing
            break;
        }
    }
    if (state == STATE_DONE)
    {             // check if the parser has reached the STATE_DONE state after processing all characters in the buffer
        return 0; // return 0 to indicate successful parsing of the request
    }
    else
    {
        return -1; // return -1 to indicate an error during request parsing
    }
}
/*
 * O_NONBLOCK is a file status flag. fcntl() first reads the existing flags so
 * setting nonblocking mode does not accidentally clear unrelated flags.
 */
static int set_nonblocking(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0); // retrieve the current file status flags for the given file descriptor (fd) using fcntl() with the F_GETFL command
    if (flags == -1)
    {                                   // check if fcntl() returned -1, indicating an error occurred while retrieving the flags
        perror("fcntl F_GETFL failed"); // print an error message to stderr describing the failure
        return -1;                      // return -1 to indicate that setting non-blocking mode failed
    }

    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) == -1)
    {                                   // set the file status flags for the given file descriptor (fd) to include O_NONBLOCK using fcntl() with the F_SETFL command
        perror("fcntl F_SETFL failed"); // print an error message to stderr describing the failure
        return -1;                      // return -1 to indicate that setting non-blocking mode failed
    }

    return 0; // return 0 to indicate that setting non-blocking mode was successful
}

int main()
{
    /*
     * socket() asks the kernel to create a TCP endpoint and returns a
     * process-local file descriptor that refers to it. The descriptor is an
     * integer handle, not the socket data itself.
     */
    int server_fd = socket(AF_INET, SOCK_STREAM, 0); // AF_INET for IPv4, SOCK_STREAM for TCP, 0 for default protocol
    if (server_fd < 0)
    {
        perror("socket failed");
        exit(EXIT_FAILURE);
    }
    if (setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &(int){1}, sizeof(int)) < 0)
    { // Allow reuse of the address, if the server is down, the port can be reused immediately
        perror("setsockopt failed");
        exit(EXIT_FAILURE);
    }
    struct sockaddr_in address = {0};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = inet_addr(IP);
    address.sin_port = htons(PORT); // TCP/IP uses network byte order; htons converts this host's integer representation.
    if (bind(server_fd, (struct sockaddr *)&address, sizeof(address)) < 0)
    {                          // Bind the socket to the specified IP and port,
        perror("bind failed"); // The API accepts a generic sockaddr pointer; this IPv4 endpoint uses sockaddr_in.
        exit(EXIT_FAILURE);
    }
    if (listen(server_fd, MAX_CLIENTS) < 0)
    {
        perror("listen failed");
        exit(EXIT_FAILURE);
    }
    /* A write to a peer-closed TCP socket can raise SIGPIPE. Ignoring it makes
     * write() report an error instead, so the process can continue serving. */
    signal(SIGPIPE, SIG_IGN);

    ClientConnection connections[MAX_CONNECTIONS] = {0};
    if (set_nonblocking(server_fd) == -1)
    {
        close(server_fd);
        exit(EXIT_FAILURE);
    }

    /*
     * epoll is a kernel-maintained readiness list. We register descriptors
     * once, then epoll_wait() reports which ones can make progress; it does
     * not read bytes or complete the HTTP protocol for us.
     */
    int epoll_fd = epoll_create1(0);
    if (epoll_fd == -1)
    {
        perror("epoll_create1 failed");
        exit(EXIT_FAILURE);
    }
    struct epoll_event server_event = {0};
    server_event.events = EPOLLIN;
    server_event.data.fd = server_fd;
    if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, server_fd, &server_event) == -1)
    { // Add the server socket to the epoll instance for monitoring,
        perror("epoll_ctl failed");
        exit(EXIT_FAILURE);
    }
    struct epoll_event ready_events[MAX_EVENTS];

    /*
     * This is level-triggered epoll: a descriptor remains ready while the
     * corresponding operation can still make progress. Each loop iteration
     * handles the listening socket or a client socket, then revisits timeouts.
     */
    while (1)
    {
        /* The timeout bounds how long we wait before checking idle clients. */
        int ready_count = epoll_wait(epoll_fd, ready_events, MAX_EVENTS, 1000);
        if (ready_count == -1)
        { // check if epoll_wait() returned -1, indicating an error occurred while waiting for events
            if (errno == EINTR)
            {             // check if the error was caused by an interrupt signal (EINTR), which can happen if the process receives a signal while waiting for events
                continue; // if it was an interrupt, simply continue the loop and call epoll_wait() again to wait for events
            }
            perror("epoll_wait failed"); // print an error message to stderr describing the failure
            exit(EXIT_FAILURE);          // exit the program with a failure status, as we cannot continue without being able to monitor events on the server socket and client connections
        }
        for (int i = 0; i < ready_count; i++)
        {
            /*
             * Readiness on the listening socket means accept() can dequeue
             * pending connections. The listener is nonblocking, so accept()
             * is drained until EAGAIN/EWOULDBLOCK says the queue is empty.
             */
            if (ready_events[i].data.fd == server_fd)
            {
                while (1)
                {
                    struct sockaddr_in client_address;
                    socklen_t client_address_len = sizeof(client_address);
                    int client_fd = accept(server_fd, (struct sockaddr *)&client_address, &client_address_len);
                    if (client_fd < 0)
                    {
                        if (errno == EAGAIN || errno == EWOULDBLOCK)
                        {
                            break;
                        }
                        if (errno == EINTR || errno == ECONNABORTED)
                        {
                            continue;
                        }
                        perror("accept failed");
                        break;
                    }
                    if (client_fd >= MAX_CONNECTIONS)
                    {
                        close(client_fd);
                        continue;
                    }
                    if (set_nonblocking(client_fd) == -1)
                    {
                        close(client_fd);
                        continue;
                    }
                    connections[client_fd] = (ClientConnection){
                        .fd = client_fd,
                        .last_active = time(NULL),
                        .bytes_read = 0};
                    struct epoll_event client_event = {0};
                    client_event.events = EPOLLIN;
                    client_event.data.fd = client_fd;
                    if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, client_fd, &client_event) == -1)
                    {
                        perror("epoll_ctl client_fd failed");
                        close(client_fd);
                        connections[client_fd].fd = 0;
                        continue;
                    }
                }
            }
            else
            {
                int client_fd = ready_events[i].data.fd;
                ClientConnection *conn = &connections[client_fd];
                if (conn->fd == 0)
                {
                    continue; // skip if the connection is not valid
                }
                ssize_t space_left = BUFFER_SIZE - 1 - conn->bytes_read;
                if (space_left <= 0)
                {
                    const char response[] = "HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\n\r\nBad Request";
                    write(client_fd, response, sizeof(response) - 1);
                    epoll_ctl(epoll_fd, EPOLL_CTL_DEL, client_fd, NULL);
                    close(client_fd);
                    *conn = (ClientConnection){0};
                    continue;
                }
                /*
                 * Read into the unused tail of this connection's buffer.
                 * TCP may split one request across reads, so bytes_read is
                 * retained until the HTTP header/body framing says it is done.
                 */
                ssize_t bytes_read = read(client_fd, conn->buffer + conn->bytes_read, (size_t)space_left);
                if (bytes_read < 0)
                {
                    if (errno != EAGAIN && errno != EWOULDBLOCK)
                    {
                        perror("read failed");
                        epoll_ctl(epoll_fd, EPOLL_CTL_DEL, client_fd, NULL);
                        close(client_fd);
                        *conn = (ClientConnection){0};
                    }
                    continue;
                }
                if (bytes_read == 0)
                {
                    epoll_ctl(epoll_fd, EPOLL_CTL_DEL, client_fd, NULL);
                    close(client_fd);
                    *conn = (ClientConnection){0};
                    continue;
                }
                conn->last_active = time(NULL);
                conn->bytes_read += bytes_read;

                conn->buffer[conn->bytes_read] = '\0';
                int request_state = request_is_complete(conn->buffer, conn->bytes_read);
                if (request_state == 1)
                {
                    continue; // request is incomplete, wait for more data
                }
                Request request = {0};
                int parse_result = request_state == 0 ? parse_request(conn->buffer, &request, conn->bytes_read) : -1;
                if (parse_result == -1)
                {
                    const char response[] = "HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\n\r\nBad Request";
                    write(client_fd, response, sizeof(response) - 1);
                }
                else
                {
                    printf("Parsed request: method=%s, path=%s, version=%s\n", request.method, request.path, request.version);
                    for (Header *header = request.headers; header != NULL; header = header->next)
                    {
                        printf("Header: %s: %s\n", header->key, header->value);
                    }
                    printf("Body: %s\n", request.body ? request.body : "(no body)");
                    printf("Request is valid.\n");
                    const char response[] = "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nHello, World!";
                    write(client_fd, response, sizeof(response) - 1);
                }
                free_headers(request.headers);
                /* This example serves one request per TCP connection. Remove
                 * the descriptor from epoll, close it, then clear our state. */
                epoll_ctl(epoll_fd, EPOLL_CTL_DEL, client_fd, NULL);
                close(client_fd);
                connections[client_fd].fd = 0;
            }
        }
        /* Idle clients can leave TCP sockets and application buffers occupied
         * indefinitely. Sweep the table periodically and release expired ones. */
        time_t now = time(NULL);
        for (int fd = 0; fd < MAX_CONNECTIONS; fd++)
        {
            if (connections[fd].fd > 0 && (now - connections[fd].last_active) > IDLE_TIMEOUT_SECONDS)
            {
                printf("Closing idle connection on fd=%d (Slowloris timeout)\n", fd);
                epoll_ctl(epoll_fd, EPOLL_CTL_DEL, fd, NULL);
                close(fd);
                connections[fd] = (ClientConnection){0};
            }
        }

    }
}
