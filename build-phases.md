# build log: from one blocking socket to an epoll event loop

`yet-another-http-server` is a single threaded, non blocking http/1.1 engine and defensive parser in c: `server.c` and `server.h`, about 650 lines, no libraries beyond libc. this is the story of how it got built in three phases, and why each phase had to exist. every phase starts from a problem the previous one couldn't solve.

| phase | what got built | the problem it ran into |
|---|---|---|
| 1 | blocking tcp sockets, one client at a time | one silent client freezes everyone, and the raw `read()` trusts the wire |
| 2 | byte by byte http state machine parser | still one client at a time, so a slow request still blocks the server |
| 3 | `epoll` event loop, per connection state, idle reaper | none left inside the scope. the edges are listed in `testing.md` section 10 |

the proof that each defense works lives in `testing.md`. this file is about why the code looks the way it does.

---

## phase 1: core networking and blocking posix sockets

**what you have at the end:** a server that accepts a tcp connection, reads some bytes, answers `Hello, World!` and hangs up. it works. it's also wrong in two ways that took the other two phases to fix.

### the mental model: a socket is a file descriptor

a file descriptor (fd) is a small integer that indexes into a per process table the kernel keeps. the integer means nothing outside this process. `fd 5` in my server and `fd 5` in the client's browser point at unrelated things. what actually identifies a tcp connection across the network is a 4 tuple:

```text
(client ip, client port, server ip, server port)
```

example: `(127.0.0.1, 54321, 127.0.0.1, 8080)`. as long as that combination is unique, the kernel can route every incoming packet to the right fd, on both machines, without either side ever knowing the other's numbers.

why `read()` and `write()` work on a socket at all: unix gives every open thing (file, pipe, socket, terminal) the same fd interface, so the same two syscalls cover all of them. that's a convention of unix design, not something specific to networking. (`recv()` and `send()` exist as socket specific versions with extra flags. this server never needs the flags.)

the lowest free number is always the one handed out next. phase 3 leans on that.

### the syscalls, in the order they run

```c
int server_fd = socket(AF_INET, SOCK_STREAM, 0);
setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &(int){1}, sizeof(int));
struct sockaddr_in address = {0};
address.sin_family = AF_INET;
address.sin_addr.s_addr = inet_addr(IP);
address.sin_port = htons(PORT);
bind(server_fd, (struct sockaddr *)&address, sizeof(address));
listen(server_fd, MAX_CLIENTS);
```

(error checks trimmed here for space: in `server.c` each call sits inside an `if (... < 0)` that runs `perror` and `exit`.)

| call | what it does | why it's there |
|---|---|---|
| `socket(AF_INET, SOCK_STREAM, 0)` | asks the kernel for a tcp endpoint, returns its fd | `AF_INET` = "address family: internet, ipv4". `SOCK_STREAM` = a reliable ordered byte stream, which is what tcp is. the `0` means "pick the default protocol for this combination", which is tcp. nothing deeper behind the `0`, it's the convention |
| `setsockopt(... SO_REUSEADDR ...)` | lets `bind()` succeed on a port that has old connections still winding down | after the server stops, its closed connections sit in `TIME_WAIT` (about 60 seconds on linux). without this option, restarting the server returns `EADDRINUSE` and you wait a minute. `SOL_SOCKET` is just the "level" argument: "this option belongs to the socket layer, not tcp or ip". convention, memorize it |
| `struct sockaddr_in address = {0}` | the ipv4 address to bind | `= {0}` zeroes every field, including `sin_zero`, 8 bytes of padding the kernel ignores but that would otherwise hold stack garbage |
| `htons(PORT)` | "host to network short": converts a 16 bit number to network byte order | network order is big endian, my x86 cpu is little endian. `8080` is `0x1F90`. in memory the cpu stores it as `90 1F`, the wire wants `1F 90`. skip `htons` and the server listens on port `36895` (`0x901F`) and nothing connects |
| `inet_addr(IP)` | parses `"127.0.0.1"` into a 32 bit address in network order | this is the real security decision of phase 1: binding to `127.0.0.1` means only processes on this machine can connect. `0.0.0.0` would expose the port to every network the machine touches. it's a legacy function that signals failure with a value that's also a valid address, and i don't check it, which is fine for a constant |
| `(struct sockaddr *)&address` | pointer cast, no bytes change | c has no inheritance, so the 1980s bsd api defined one generic `struct sockaddr` and every family specific struct puts the family field at the same offset. `bind()` reads that first field to learn what it's really holding. historical convention, memorize it |
| `bind` | attaches the socket to ip and port | before this the socket has no address, nothing can reach it |
| `listen(server_fd, MAX_CLIENTS)` | marks it as a passive socket that accepts connections | the `10` is the length of the kernel's queue of fully established connections waiting for `accept()`. it's a hint to the kernel, not a cap on active clients |

### where the handshake really happens

the tcp 3 way handshake (`SYN`, `SYN-ACK`, `ACK`) is completed by the kernel, triggered by the client's `connect()`. my code isn't involved. by the time `accept()` runs, the connection already exists and is sitting in the queue from `listen()`. so:

```c
int client_fd = accept(server_fd, (struct sockaddr *)&client_address, &client_address_len);
```

`accept()` doesn't dial anyone. it picks up a call that's already ringing. and it returns a **new** fd: `server_fd` stays the greeter that only ever hands out connections, `client_fd` is bound to that one client's 4 tuple. a busy server is one listening fd and n connected fds.

`client_address_len` is passed by pointer because it's an in/out argument: you tell the kernel how big your struct is, it tells you how many bytes it filled in.

### the loop

the phase 1 version, from my notes (it's gone from the final `server.c`):

```c
while(1){
    int client_fd = accept(server_fd, (struct sockaddr *)&client_address, &client_address_len);
    char buffer[BUFFER_SIZE] = {0};
    ssize_t bytes_read = read(client_fd, buffer, BUFFER_SIZE);
    printf("Received message: %s\n", buffer);
    const char response[] = "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nHello, World!";
    write(client_fd, response, sizeof(response) - 1);
    close(client_fd);
}
```

`sizeof(response) - 1` drops the string's terminating `'\0'`: that byte belongs to c, not to http. `Content-Length: 13` is the byte count of `Hello, World!`, the one thing the client needs to know where the body ends.

### problem 1: the single client bottleneck

`accept()` blocks until a client arrives. `read()` blocks until that client sends something. there's one thread. so while the server waits on one client, nobody else is served.

i rebuilt this loop from my notes and tried it: one client connects and says nothing, a second client asks for a page.

```text
A: connected, silent
B: curl -m 3 -> '[http 000] exit via curl' exit 28 after 3.0s
B again after A closed -> 'Hello, World![http 200]'
```

`curl` exit `28` is its own timeout. the moment A disconnected, B was served instantly. a slowloris attacker doesn't even need to be clever: sit on one connection and the whole server is down.

### problem 2: the wire isn't trusted, and phase 1 trusted it

phase 1 code again:

```c
char buffer[BUFFER_SIZE] = {0};
ssize_t bytes_read = read(client_fd, buffer, BUFFER_SIZE);
printf("Received message: %s\n", buffer);
```

three assumptions in three lines:

1. one `read()` is one whole request. tcp is a byte stream with no message boundaries, so a request can arrive in pieces, or two requests can arrive glued together.
2. the client sends text.
3. the buffer ends with a `'\0'`, so `printf("%s")` knows where to stop.

the third one is a bug i can show. `{0}` fills the 1024 byte buffer with zeros, but then `read()` is allowed to overwrite all 1024 of them. a client that sends exactly 1024 bytes removes the last terminator, and `printf` keeps reading memory past the end of the array looking for one. that's an out of bounds read: undefined behavior.

when i reproduced it, the server printed all 1024 `A`s, found a zero byte right after the array by luck, and carried on. **it did not crash.** that's the dangerous part: the bug looks fine until the byte after the buffer isn't a zero, and then you leak stack contents into the log or fault. "didn't crash when i tried it" proves nothing about undefined behavior.

fix, in the final code: never ask `read()` for the whole buffer, ask for one byte less, so a terminator always fits:

```c
ssize_t space_left = BUFFER_SIZE - 1 - conn->bytes_read;
```

and never print input before it's been validated. both of those fixes ship in phase 2 and 3.

**the defender's angle:** parsing is where servers get owned, so the first line of defense is deciding what the server will refuse to be. a loopback bind and a hardcoded response shrink the attack surface before any parsing exists.

---

## phase 2: a deterministic http/1.1 state machine parser

**what you have at the end:** `parse_request()`, a function that turns raw bytes into a `Request` struct and says no to anything that doesn't fit, one byte at a time.

### why not `strtok` or `sscanf`

the obvious first move is to cut the request into pieces with `strtok` (split on delimiters) or `sscanf` (pattern match). both fail the same way: they split first and ask questions later.

- `strtok` keeps hidden static state (it isn't reentrant) and assumes a well formed c string. feed it 10,000 bytes with no space or newline and it walks to the end of the buffer looking for a delimiter.
- `sscanf("%s %s %s")` copies whatever it finds. an unbounded `%s` is a buffer overflow waiting for a long enough token. a bounded one silently truncates. either way, `GET /a b HTTP/1.1` becomes three tokens and the parser carries on with a wrong picture of the request.

a finite state machine reverses the order: it only ever asks "is this byte legal in this state?". each byte either moves to the one state that may follow, or goes to `STATE_ERROR` and the parse is over. there is no state in which "anything goes".

### the states

```c
typedef enum {
    STATE_METHOD, STATE_PATH, STATE_VERSION,
    STATE_HEADER_KEY, STATE_HEADER_VALUE,
    STATE_BODY, STATE_DONE, STATE_ERROR
} ParserState;
```

| state | consumes until | accepts | otherwise |
|---|---|---|---|
| `STATE_METHOD` | a space | `GET` or `POST` | `STATE_ERROR` |
| `STATE_PATH` | a space | a token starting with `/` | `STATE_ERROR` |
| `STATE_VERSION` | `\r\n` | exactly `HTTP/1.1` | `STATE_ERROR` |
| `STATE_HEADER_KEY` | `:`, or a blank line | key goes on the list, or end of headers | `STATE_ERROR` at the 17th header |
| `STATE_HEADER_VALUE` | `\r\n` | value, with the framing rules below | `STATE_ERROR` on duplicate `Content-Length` or any `Transfer-Encoding` |
| `STATE_BODY` | `Content-Length` bytes | the body | `STATE_ERROR` if the buffer runs out first |
| `STATE_DONE` | n/a | n/a | n/a |

example trace for `GET /a HTTP/1.1\r\nHost: x\r\n\r\n`:

```text
METHOD "GET" ok -> PATH "/a" ok -> VERSION "HTTP/1.1" ok
  -> HEADER_KEY "Host" -> HEADER_VALUE "x" -> HEADER_KEY (blank line) -> DONE
```

### parsing in place

the parser doesn't copy anything. when it hits a delimiter it overwrites it with `'\0'` and stores a pointer to where the token started:

```c
buffer[i] = '\0';        // replace the space character with a null terminator to mark the end of the current token (e.g., method, path, version)
request->method = start; // set the method field of the request structure to point to the start of the buffer, which now contains the HTTP method string
```

after those two lines, `method` points at `GET\0` inside the original buffer.

why: no `malloc` per token, so there's nothing to leak and no allocation size an attacker can influence. the cost is two rules. the buffer has to outlive the `Request` (the header file says so), and the raw bytes are gone after parsing: the spaces and colons are now zeros, so you can't parse the same buffer twice.

the one thing that does allocate is the header list, one node per header:

```c
typedef struct header {
    char *key;
    char *value;
    struct header *next;
} Header;
```

the node holds pointers into the buffer, not strings. `free_headers()` frees the nodes and is called on every exit path, success or failure. error paths are where leaks hide, because the code that's easiest to forget is the code that runs when something went wrong.

new headers get prepended (`new_header->next = request->headers`): an O(1) insert with no tail pointer to maintain. the visible side effect is that headers log in reverse order, `Host` last.

### `MAX_HEADERS` and the allocation budget

```c
const int MAX_HEADERS = 16;
...
if (header_count >= MAX_HEADERS)
{
    state = STATE_ERROR;
    break;
}
Header *new_header = malloc(sizeof(Header));
```

an attacker who sends `a: b\r\n` forever makes the server `malloc` forever. the cap bounds what one request can make the server allocate. it's checked before the `malloc`, and the `malloc` result is checked for `NULL` after. why 16: a number big enough for any real request this server will see, small enough to be a hard stop. nothing derives it, it's a judgment call. (in phase 3 the 1023 byte buffer also bounds the header count, so `MAX_HEADERS` became the explicit rule and the buffer the backstop.)

### `Content-Length` and `strtol`

the body length is an attacker supplied number, so it gets treated as hostile until proven clean:

```c
char *end = NULL;
long parsed_length = strtol(start, &end, 10);
if (end == start || *end != '\0' || parsed_length < 0 || parsed_length > INT_MAX)
{
    state = STATE_ERROR;
    break;
}
content_length = (int)parsed_length;
```

why `strtol` and not `atoi`: `atoi("12abc")` returns `12` and `atoi("abc")` returns `0`, with no way to tell "zero" from "not a number". `strtol` returns `end`, a pointer to the first byte it couldn't use, which turns validation into three pointer checks:

| condition | what it catches | example |
|---|---|---|
| `end == start` | no digits at all | `Content-Length: abc` |
| `*end != '\0'` | digits followed by junk | `Content-Length: 12abc` |
| `parsed_length < 0` | negative | `Content-Length: -5` |
| `parsed_length > INT_MAX` | too big for the `int` that stores it (`strtol` returns `LONG_MAX` on overflow, so overflow lands here too) | `Content-Length: 99999999999` |

the same checks run in a second place, `request_is_complete()`, which decides how many bytes to wait for before parsing starts. that function has its own rules (below) because it has a different job.

### rejecting framing ambiguity upfront

the length of a request body is the one fact that two http parsers must agree on. if they don't, an attacker can hide a second request inside the first. the classic form is `Content-Length` plus `Transfer-Encoding: chunked` in the same request: a proxy that obeys one and a server that obeys the other see different request boundaries.

the choice was between writing logic to decide which header wins, or refusing the request. clever logic can still disagree with the other end, in a different place. refusing can't disagree with anything:

```c
if (has_length)
{                        // reject mixed framing and duplicate Content-Length headers
    state = STATE_ERROR;
    break;
}
...
if (request->headers->key && strcmp(request->headers->key, "Transfer-Encoding") == 0)
{
    state = STATE_ERROR; // reject Transfer-Encoding in phase 2 to avoid request smuggling ambiguity
    break;
}
```

so: a second `Content-Length` is an error, and any `Transfer-Encoding` is an error, because chunked bodies aren't implemented, and parsing a format you don't implement is how ambiguity gets in.

### the bug that came from "one `read()` is one request"

phase 2's first version still read once and parsed. then i learned tcp doesn't preserve boundaries, and wrote `request_is_complete()` to answer "have all the bytes arrived yet?" before the parser runs. its contract is three return values:

| returns | meaning | caller does |
|---|---|---|
| `1` | headers or body still incomplete | wait for more bytes |
| `0` | all framed bytes are here | parse |
| `-1` | the framing itself is malformed | answer `400` without parsing |

the first version had a boundary bug. it copied the headers into a scratch buffer up to the blank line, which cut the final `\r\n` off the last header. the loop scans line by line looking for `\r\n`, so when `Content-Length` happened to be the last header, the scan never found the end of that line, never saw the header, and concluded "no body, complete". the server decided the request was over while the body was still arriving. the fix is two bytes, `+ 2` on the bound check and the copy, so the last header keeps its terminator. the same version compared the header name with a case sensitive `strncmp`, which `request_is_complete()` now replaces with `strncasecmp`.

### what phase 2 leaves open

two things, and the second is the reason for phase 3:

1. the parser still reads exactly one request from exactly one blocking `read()` loop, so a request that arrives slowly blocks everything behind it.
2. `request_is_complete()` matches header names case insensitively but `parse_request()` compares them case sensitively. the proof of what that does is in `testing.md` section 10.

**the defender's angle:** parser differentials are the whole story of smuggling. the defense that scales isn't a smarter parser, it's a stricter one: fewer accepted shapes, so there are fewer places to disagree.

---

## phase 3: a non blocking `epoll` event loop and dos resilience

**what you have at the end:** one thread that holds around a thousand connections at once, answers the ones that have something to say, and throws away the ones that don't. a silent client costs one slot in an array.

### the mental model: one watchlist in the kernel

blocking design: one thread waits on one socket. the alternative to a thread per client is asking the kernel a different question: "of all these sockets, which ones can make progress right now?"

`epoll` is that. the kernel keeps a watchlist (`epoll_fd`). you add sockets to it once, then `epoll_wait()` sleeps until at least one of them is ready and hands back only the ready ones.

```c
int epoll_fd = epoll_create1(0);
struct epoll_event server_event = {0};
server_event.events = EPOLLIN;
server_event.data.fd = server_fd;
epoll_ctl(epoll_fd, EPOLL_CTL_ADD, server_fd, &server_event);
```

(error checks trimmed again: the real calls are wrapped in `if (... == -1)`.)

| name | what it means | convention or reason |
|---|---|---|
| `epoll_create1(0)` | make a new watchlist, return its fd | the `1` is a version suffix: the older `epoll_create(size)` had a size argument that has been ignored for years. `0` means no flags. memorize it |
| `EPOLLIN` | "in": there's something to read | on the listening socket it means "a connection is waiting in the accept queue" |
| `data.fd` | a tag stored with the registration, returned with the event | it's how the loop knows which socket woke it up |
| `EPOLL_CTL_ADD` / `EPOLL_CTL_DEL` | the "ctl" operations: add or remove an fd | `epoll_ctl` is "control epoll" |

the loop is level triggered, which is the default because i never set `EPOLLET`. level triggered means "tell me for as long as the socket is readable". edge triggered means "tell me once, when it becomes readable", and if you don't drain everything in that one wakeup, the rest sits there unannounced. with a fixed 1023 byte buffer and one request per connection, the level triggered contract is the safer one: leave bytes unread and the kernel reminds you.

### `O_NONBLOCK` on both kinds of fd

```c
static int set_nonblocking(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);
    ...
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) == -1)
    ...
}
```

`fcntl` is "file control". `F_GETFL` / `F_SETFL` are "get / set file status flags", naming convention. `O_NONBLOCK` is an `open()` flag ("O_" for open). the get first, then `flags | O_NONBLOCK`, is deliberate: `F_SETFL` replaces the whole flag word, so setting without reading first wipes out whatever else was set.

why non blocking on `server_fd`: epoll says "a connection is ready", but between that report and the `accept()` call the client can disconnect. a blocking `accept()` on an empty queue would hang the entire loop. non blocking returns `EAGAIN` immediately instead.

why non blocking on every `client_fd`: readiness is a hint, not a promise. a blocking `read()` after a readiness report can still block (the linux man pages document cases where a socket is reported readable and then nothing is there to read). with `O_NONBLOCK` the worst case is `EAGAIN`, and the loop moves on.

the way to think about it is producer and consumer. the kernel and the network are producers that can stall or lie. the loop is the only consumer, and there's only one of it. one blocked consumer is a dead server, so no read or accept is allowed to wait.

the accept path is drained until the queue is empty:

```c
while (1)
{
    int client_fd = accept(server_fd, (struct sockaddr *)&client_address, &client_address_len);
    if (client_fd < 0)
    {
        if (errno == EAGAIN || errno == EWOULDBLOCK) { break; }
        if (errno == EINTR || errno == ECONNABORTED) { continue; }
        perror("accept failed");
        break;
    }
```

| errno | meaning | action | why |
|---|---|---|---|
| `EAGAIN` / `EWOULDBLOCK` | queue is empty | `break` | done for now. both names exist because posix allows them to differ, on linux they're the same value, so checking both is convention |
| `EINTR` | a signal interrupted the call | `continue` | not a failure, retry |
| `ECONNABORTED` | client left after the handshake, before `accept` | `continue` | one dead client must not stop the others |
| anything else | a real problem | log and `break` | |

### the state table: per connection memory

```c
#define MAX_CONNECTIONS 1024

typedef struct ClientConnection {
    int fd;
    time_t last_active;
    ssize_t bytes_read;
    char buffer[BUFFER_SIZE];
} ClientConnection;

ClientConnection connections[MAX_CONNECTIONS] = {0};
```

the kernel remembers tcp state. it doesn't remember "client 7 has sent 3 of the 10 promised body bytes". that's application state and the loop has to keep it. an event loop interleaves hundreds of clients, so a local variable in the read path would be overwritten by the next client's wakeup. each connection gets its own slot.

why it's indexed by the fd number: `connections[client_fd]` is a direct array lookup from the tag `epoll` hands back. no hashing, no search, no allocation. it works because the kernel hands out the lowest free fd number, so live fds are packed into a small range. the cost is that `MAX_CONNECTIONS` is a ceiling on descriptor numbers, not on clients: the process's own fds (`0` to `4` here) eat slots too, which is why 1100 connections produced 1019 held slots in testing.

two details about the array itself. it's a fixed size local in `main()`, not declared `static` and not `malloc`ed. that works because `main` never returns, so the array lives for the whole process. at 1048 bytes per slot it's 1,073,152 bytes (checked with `sizeof`), about 1 MB of the default 8 MB stack. fixed size means nothing to leak and no way for an attacker to make it grow.

how a request survives several wakeups, concretely. a `POST` with `Content-Length: 10` arrives in three pieces:

```text
wakeup 1: read 20 bytes  -> bytes_read = 20, no blank line yet     -> request_is_complete = 1 -> wait
wakeup 2: read 18 bytes  -> bytes_read = 38, headers done, 5 of 10 -> request_is_complete = 1 -> wait
wakeup 3: read 5 bytes   -> bytes_read = 43, body complete         -> request_is_complete = 0 -> parse, answer, close
```

each `read()` lands after the previous bytes because the destination is `conn->buffer + conn->bytes_read`, and it's asked for at most `BUFFER_SIZE - 1 - conn->bytes_read` bytes: never more than the room that's left, so it can't write past the array.

### cleanup hygiene: `EPOLL_CTL_DEL`, `close`, zero

every way a connection can end runs the same three steps:

```c
epoll_ctl(epoll_fd, EPOLL_CTL_DEL, client_fd, NULL);
close(client_fd);
*conn = (ClientConnection){0};
```

| step | why |
|---|---|
| `EPOLL_CTL_DEL` | take it off the watchlist explicitly. `close()` also does this, but only once the last reference to the underlying socket is gone, so spelling it out removes a subtle failure mode |
| `close` | return the fd number to the kernel and release the socket |
| zero the struct | this is the one that matters for security. fd numbers get reused immediately: the next `accept()` can return the exact same number. leftover `bytes_read` or buffer contents would be glued onto a stranger's request, which is cross connection data bleed |

the accept path also builds the slot from scratch with a compound literal, `connections[client_fd] = (ClientConnection){ .fd = ..., .last_active = ..., .bytes_read = 0 }`, and c zeroes every field not named, including the 1024 byte buffer. so a recycled slot always starts clean even if a cleanup path missed.

one inconsistency, stated plainly: the success path finishes with `connections[client_fd].fd = 0;` (marking the slot unused), while the error paths and the reaper zero the whole struct. nothing breaks, because the accept path rewrites the full struct and `conn->fd == 0` makes the loop skip the slot. it's just two styles for the same result.

### the 1000 ms tick and the idle reaper

```c
int ready_count = epoll_wait(epoll_fd, ready_events, MAX_EVENTS, 1000);
```

the last argument is a timeout in milliseconds. this is the detail the slowloris defense hangs on. with `-1` the call sleeps until something happens. but slowloris is an attack made of *nothing happening*: if every client goes quiet, `epoll_wait` never returns and no code gets to ask "who's been quiet too long?". a 1000 ms timeout is a heartbeat: the loop wakes at least once a second whether or not there are events, and every pass ends with the sweep.

```c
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
```

`IDLE_TIMEOUT_SECONDS` is `5`. `last_active` is refreshed only when a `read()` returns real bytes, so silence is what ages a connection. the sweep is 1024 comparisons per pass, trivial. whole second `time()` plus a strict `>` plus the 1 second heartbeat means a silent socket is closed between a bit over 5 and about 7 seconds after its last byte. in testing it died at 6.3.

why 5 seconds and why 1000 ms: both are judgment calls. 5 seconds is long enough for a slow but honest client on a bad network to finish a request this small, short enough that a slot isn't held for long for free. nothing derives either number.

### the rest of the loop, and why it looks like this

| piece | what it does | why |
|---|---|---|
| `MAX_EVENTS 10` | at most 10 ready fds come back from one `epoll_wait` | a batch size. because the loop is level triggered, anything not returned this time is reported on the next call, so nothing is lost |
| `EINTR` check on `epoll_wait` | retry if a signal interrupted the wait | an interrupted system call isn't an error |
| `signal(SIGPIPE, SIG_IGN)` | a write to a dead socket returns `EPIPE` instead of killing the process | one rude client must never take the server down. in this server it's insurance (one write per connection), see `testing.md` section 9 |
| `if (conn->fd == 0) continue;` | skip events for slots that aren't live | defensive guard against an event for an fd the table doesn't own |
| one request per connection | after the response: `EPOLL_CTL_DEL`, `close`, `.fd = 0` | no keep alive means leftover bytes can never be reinterpreted as a second request, and no connection lives past its one answer |

why one thread and no locks: a single thread means `connections` is touched by exactly one piece of code, so there are no data races and nothing to lock. the cost is that any slow operation inside the loop stalls everyone. here every handler is microseconds of work (parse a kilobyte, write 60 bytes), so that trade is a good one. threads would buy parallelism this workload doesn't need and charge a stack per connection plus a locking story for the shared table.

**the defender's angle:** a server's capacity is a budget an attacker tries to spend for free. the pattern in phase 3 is to cap every resource (1023 bytes per buffer, 1024 slots, 5 idle seconds, 16 headers) and to make sure no client can hold any of them without paying in bytes.

---

## final architecture and completion summary

| component | mechanism | security guarantee | boundary |
|---|---|---|---|
| listener | `socket`, `SO_REUSEADDR`, `bind` to `127.0.0.1:8080`, `listen` backlog `10`, `O_NONBLOCK` | not reachable from other machines | local processes can reach it |
| event loop | one `epoll_fd`, level triggered, `epoll_wait` with a `1000` ms timeout | a silent client never blocks anyone else | single thread, so slow handlers would stall everyone (they don't) |
| connection table | `ClientConnection connections[MAX_CONNECTIONS]`, indexed by fd, 1048 bytes per slot | memory is fixed up front, no per client allocation | 1019 usable slots in testing; saturable by that many idle sockets |
| input buffer | `BUFFER_SIZE` 1024, reads capped at `BUFFER_SIZE - 1` | `read()` cannot overflow, string functions always find a terminator | requests over 1023 bytes are rejected, legitimate or not |
| completeness check | `request_is_complete()`: `1` wait, `0` parse, `-1` reject | multi segment requests are reassembled, bad framing never reaches the parser | matches `Content-Length` case insensitively |
| parser | `parse_request()` state machine, `ParserState`, in place, `MAX_HEADERS` 16 | only `GET`/`POST`, `HTTP/1.1`, path starting `/`, at most 16 headers | matches `Content-Length` and `Transfer-Encoding` case sensitively, assumes one byte after the colon |
| framing rules | `strtol` strict checks, duplicate `Content-Length` and any `Transfer-Encoding` rejected | no ambiguous body length | see the case sensitivity row above |
| idle reaper | `last_active`, `IDLE_TIMEOUT_SECONDS` 5, sweep every pass | silent sockets are closed in about 5 to 7 seconds | measures silence, not total request time, so a slow trickle survives |
| cleanup | `EPOLL_CTL_DEL`, `close`, zero the slot, `free_headers` on every path | no leaked descriptors or header nodes, no data carried between connections | none known |
| failure isolation | `signal(SIGPIPE, SIG_IGN)`, `EAGAIN`/`EINTR`/`ECONNABORTED` handled, one request per connection | a misbehaving client costs its own slot, never the process | none known |

the server is finished at phase 3: a non blocking http/1.1 engine that parses defensively, holds a fixed budget of connections, and drops the ones that stall. what it was tested against, including the places where the guarantees stop, is in `testing.md`.
