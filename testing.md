# testing: attacking my own http server on purpose

`yet-another-http-server` is a single threaded, non blocking http/1.1 engine in c. this file is the proof side of the project: every defense in `server.c` gets an attack thrown at it, with the exact bytes, the exact response, and the exact code that decided the outcome.

all outputs below are real captures from one session (gcc 13.3.0, linux 6.18). nothing is paraphrased from memory. where a test showed me something i didn't expect, it stays in, because a defense writeup that only lists wins is marketing.

## contents

1. setup
2. threat model
3. test 1: valid `GET` and `POST`
4. test 2: one request, many tcp segments
5. test 3: request smuggling and content length abuse
6. test 4: malformed request lines and header floods
7. test 5: oversized input and buffer exhaustion
8. test 6: slowloris and idle socket starvation
9. test 7: abrupt disconnects and `SIGPIPE`
10. what v1 does not cover
11. verification checklist

---

## 1. setup

build:

```bash
gcc -Wall -Wextra -g server.c -o server
```

| part | what it does | why it's here |
|---|---|---|
| `gcc` | the c compiler | no deeper reason, it's the tool |
| `-Wall` | "warnings, all". a bundle of the common warnings (unused variables, missing returns) | `-Wall` is a historical misnomer: it does not enable all warnings, just the set the gcc authors considered the usual suspects. memorize it as "the standard bundle" |
| `-Wextra` | the next batch of warnings (sign compare, unused parameters) | this server mixes `ssize_t`, `size_t`, `long` and `int` everywhere. sign mismatches are exactly where length checks go wrong, so i want them loud |
| `-g` | keep debug symbols | so a crash in gdb shows function names instead of addresses |
| `-o server` | name the output file | otherwise gcc writes `a.out` |

it compiles with zero warnings. run it:

```bash
./server
```

it listens on `127.0.0.1:8080` (`IP` and `PORT` in `server.h`). for the logs to show up in real time when you redirect stdout to a file, wrap it in `stdbuf -oL ./server`. that forces line buffering, because c's `printf` is fully buffered when stdout isn't a terminal. `-oL` means "output, Line buffered".

every raw payload test below uses this helper. i use python sockets instead of `curl` because curl politely fixes malformed requests before sending them, which defeats the point:

```python
import socket

def send(payload, wait=0.5):
    s = socket.create_connection(("127.0.0.1", 8080))
    s.sendall(payload)
    s.settimeout(wait)
    out = b""
    try:
        while True:
            d = s.recv(4096)
            if not d:
                break
            out += d
    except socket.timeout:
        out += b"<<still open>>"
    except ConnectionResetError:
        out += b"<<connection reset by peer>>"
    s.close()
    return out
```

`send()` returns whatever the server wrote, plus a marker if the connection stayed open (`<<still open>>`) or was torn down abruptly (`<<connection reset by peer>>`). those markers matter: how a connection ends is part of the behavior.

## 2. threat model

what the server exposes: one tcp listener on `127.0.0.1:8080`. loopback only, so another machine can't reach it at all. anything running locally can. it speaks `GET` and `POST` over `HTTP/1.1`, answers every valid request with the same `200`, answers everything else with the same `400`, and closes the connection after one response.

the core rule: **never trust the wire.** tcp delivers bytes. it doesn't know what http is, doesn't preserve message boundaries, and doesn't care if the sender is lying. so every one of these is attacker controlled:

| attacker controls | what goes wrong if you trust it | where it's tested |
|---|---|---|
| how the request is split into tcp segments | you treat one `read()` as one request | test 2 |
| `Content-Length`, `Transfer-Encoding` | you and the next hop disagree on where the request ends (smuggling) | test 3 |
| method, path, version, header count | parser accepts junk, or allocates without bound | test 4 |
| total bytes sent | buffer overflow, or an unbounded buffer | test 5 |
| timing (silence, or trickling) | sockets and buffers held forever | test 6 |
| how the connection ends (fin vs rst) | write to a dead socket kills the process | test 7 |

out of scope for v1: tls, authentication, routing, file serving, keep alive, chunked bodies, ipv6, and any attacker that can already run code on the machine. section 10 lists the edges inside the scope where the defense is thinner than the rest.

---

## 3. test 1: valid `GET` and `POST`

**what it is.** the baseline. before attacking anything, prove the happy path works, otherwise every "400" later could just mean "broken".

**reproduce:**

```bash
curl -si http://127.0.0.1:8080/hello -H 'X-Test: 1'
curl -si -X POST http://127.0.0.1:8080/submit -d 'name=mark'
```

**observed response (both):**

```http
HTTP/1.1 200 OK
Content-Length: 13

Hello, World!
```

**observed server log for the `GET`:**

```text
HTTP Version: HTTP/1.1
Parsed request: method=GET, path=/hello, version=HTTP/1.1
Header: X-Test: 1
Header: Accept: */*
Header: User-Agent: curl/8.5.0
Header: Host: 127.0.0.1:8080
Body: (no body)
Request is valid.
```

and for the `POST`: the headers include `Content-Length: 9` and the log ends with `Body: name=mark`.

two things worth noticing. the headers print in reverse order (`Host` last, though curl sent it first): `parse_request` prepends each new `Header` node to the list, which is an O(1) insert with no tail pointer to track. and the body is a pointer into the connection buffer, not a copy.

**what protects us.** nothing special here, this is the success path through the same code the attacks hit: `request_is_complete()` returns `0`, then `parse_request()` walks the state machine to `STATE_DONE`:

```c
int request_state = request_is_complete(conn->buffer, conn->bytes_read);
if (request_state == 1)
{
    continue; // request is incomplete, wait for more data
}
Request request = {0};
int parse_result = request_state == 0 ? parse_request(conn->buffer, &request, conn->bytes_read) : -1;
```

`request_state == -1` (malformed framing) never reaches the parser: the ternary turns it straight into `parse_result = -1`, which sends the `400`. that ordering is the point: framing is judged before parsing starts.

---

## 4. test 2: one request, many tcp segments

**what it is.** tcp is a byte stream. a client can send one http request as one segment, or as ten, split anywhere: in the middle of a header name, between the headers and the body, even between `\r` and `\n`. a server that assumes "one `read()` equals one request" works in testing (localhost sends small requests in one segment) and breaks in production.

the mental model: tcp is a garden hose, not a stack of envelopes. the water arrives continuously and `read()` gives you however much has shown up so far.

**reproduce:** send one `POST` in four separate `sendall()` calls, cutting inside a header name and inside the body:

```python
import socket, time

s = socket.create_connection(("127.0.0.1", 8080))
parts = [b"POST /f HTTP/1.1\r\nHo", b"st: x\r\nContent-Len", b"gth: 10\r\n\r\nabcde", b"fghij"]
for p in parts:
    s.sendall(p)
    time.sleep(0.4)          # let the server wake up and process each piece alone
    s.settimeout(0.4)
    try:
        print("got:", s.recv(4096))
    except socket.timeout:
        print("got: nothing yet")
```

**observed:**

```text
sent: b'POST /f HTTP/1.1\r\nHo'
  got: nothing yet
sent: b'st: x\r\nContent-Len'
  got: nothing yet
sent: b'gth: 10\r\n\r\nabcde'
  got: nothing yet
sent: b'fghij'
  got: b'HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nHello, World!'
```

three epoll wakeups, three partial buffers, zero responses, then one `200` the moment the 10th body byte lands. the server held the request across wakeups without parsing it half done.

the third segment is the interesting one: headers are complete (`\r\n\r\n` present) but only 5 of the promised 10 body bytes have arrived. that's the case a naive "found the blank line, we're done" check gets wrong.

**what protects us.** two pieces working together. first, per connection state that survives between wakeups:

```c
typedef struct ClientConnection {
    int fd;
    time_t last_active;
    ssize_t bytes_read;
    char buffer[BUFFER_SIZE];
} ClientConnection;
```

second, `read()` appends to the unused tail of that buffer instead of overwriting from the start:

```c
ssize_t bytes_read = read(client_fd, conn->buffer + conn->bytes_read, (size_t)space_left);
...
conn->bytes_read += bytes_read;
conn->buffer[conn->bytes_read] = '\0';
int request_state = request_is_complete(conn->buffer, conn->bytes_read);
if (request_state == 1)
{
    continue; // request is incomplete, wait for more data
}
```

why the state lives in a per connection struct and not a local variable: the event loop interleaves hundreds of clients. a local would be overwritten by the next client's wakeup. the struct is the loop's memory of "where was client 7 up to".

`request_is_complete()` is the gatekeeper. its return codes are `1` (need more bytes), `0` (complete), `-1` (malformed). the body check is one comparison:

```c
if (bytes_read < header_end_offset + 4 + content_length)
{
    return 1; // return 1 (incomplete) if we haven't received the full body yet
}
```

`header_end_offset + 4` is where the body starts (the `+4` skips the `\r\n\r\n` itself), so the expression reads "have i received headers plus all `content_length` body bytes yet".

---

## 5. test 3: request smuggling and content length abuse

**what it is.** request smuggling happens when two systems in a chain disagree about where one request ends and the next begins. a proxy thinks the request is 4 bytes of body, the backend thinks it's chunked and the "body" is actually the start of a second request. the attacker hides a request inside the first one and it executes with someone else's identity.

example of the disagreement, `CL.TE` (proxy trusts `Content-Length`, backend trusts `Transfer-Encoding`):

```text
POST / HTTP/1.1
Content-Length: 4
Transfer-Encoding: chunked

abcd
```

the framing headers are the only thing telling a parser how long the body is. if there are two of them, or one of them is garbage, there's no safe interpretation. the defense here isn't clever code that picks the right header. it's refusing to guess.

**reproduce:**

```python
send(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\nabcd")
send(b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
send(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\nabcd")
send(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: -5\r\n\r\nabcd")
send(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 12abc\r\n\r\nabcd")
send(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 99999999999\r\n\r\nabcd")
```

**observed:** all six return the same thing:

```text
b'HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\n\r\nBad Request'
```

| payload | rejected by | why |
|---|---|---|
| `Content-Length` + `Transfer-Encoding` | `parse_request` | any `Transfer-Encoding` header is refused |
| `Transfer-Encoding: chunked` alone | `parse_request` | chunked bodies aren't implemented, so refusing is the only safe answer |
| two `Content-Length` headers (same value) | `parse_request` | `has_length` is already set on the second one |
| `Content-Length: -5` | `request_is_complete` | `parsed_length < 0` |
| `Content-Length: 12abc` | `request_is_complete` | `strtol` stopped on `a`, which isn't whitespace or `\r` |
| `Content-Length: 99999999999` | `request_is_complete` | `parsed_length > INT_MAX` |

(the "rejected by" column comes from reading the code path for each payload. the wire only shows the `400`.)

**what protects us.** two layers, because the work is split across two functions. layer one is `request_is_complete()`, which decides how many bytes to wait for. its `Content-Length` parsing is deliberately strict:

```c
// check if the line is long enough to contain the key, and use case-insensitive comparison to prevent request smuggling
if (line_length >= cl_key_len && strncasecmp(line, cl_key, cl_key_len) == 0)
{
    ...
    char *end = NULL;                             // pointer to store the location where strtol stops parsing
    long parsed_length = strtol(value, &end, 10); // convert the extracted string value into a base-10 long integer

    // validate that strtol consumed valid digits, did not overflow, and stopped at a valid HTTP whitespace or carriage return
    if (end == value || (end != line_end && *end != ' ' && *end != '\t' && *end != '\r') || parsed_length < 0 || parsed_length > INT_MAX)
    {
        return -1; // return -1 indicating a malformed Content-Length value, neutralizing potential desync attacks
    }
```

why `strtol` and not `atoi`: `atoi("12abc")` quietly returns `12` and `atoi("abc")` returns `0`. it has no way to say "this wasn't a number". `strtol` hands back `end`, the pointer to the first character it couldn't use, so the code can check that the whole value was digits. the last condition in that `if` (`> INT_MAX`) also catches overflow: on overflow `strtol` returns `LONG_MAX`, which is bigger than `INT_MAX`.

layer two is `parse_request()`, which enforces the "exactly one framing mechanism" rule:

```c
if (request->headers->key && strcmp(request->headers->key, "Content-Length") == 0)
{
    if (has_length)
    {                        // reject mixed framing and duplicate Content-Length headers
        state = STATE_ERROR;
        break;
    }
    ...
}
if (request->headers->key && strcmp(request->headers->key, "Transfer-Encoding") == 0)
{
    state = STATE_ERROR; // reject Transfer-Encoding in phase 2 to avoid request smuggling ambiguity
    break;
}
```

why reject instead of resolving: if this server picked "`Transfer-Encoding` wins" and the proxy in front picked "`Content-Length` wins", the disagreement is still there, just with a different winner. refusing the whole message is the only choice that can't disagree with anything.

there's a second guarantee that isn't visible in the code: after a response the server calls `close(client_fd)`. one request per connection means leftover bytes can never be reinterpreted as the start of a second request on the same socket. keep that in mind for section 10.

**one bug worth telling, because it's the reason for a `+ 2` in the code.** an earlier version copied the headers into `header_copy` up to `header_end_offset`, which chopped the final `\r\n` off the last header. if `Content-Length` happened to be the last header, `strstr(line, "\r\n")` found nothing, the loop quit, and the server decided "no content length, no body, complete" while the real body was still on its way. that's a framing disagreement: this server thinks the request is over, the client (or a proxy in front) thinks it isn't. the fix is the `+ 2` on both the bound check and the copy:

```c
if (header_end_offset + 2 >= BUFFER_SIZE)
...
memcpy(header_copy, buffer, (size_t)header_end_offset + 2);
header_copy[header_end_offset + 2] = '\0';
```

the same early version compared the header name with plain `strncmp`, so `content-length:` in lowercase was invisible to it. the framing function now uses `strncasecmp`. section 10 explains why the parser function didn't get the same treatment.

---

## 6. test 4: malformed request lines and header floods

**what it is.** the request line (`GET /path HTTP/1.1`) and the header block are text a parser has to cut into pieces. every cut is a place to be tricked: extra spaces, wrong version, a path that isn't a path, ten thousand headers.

**reproduce:**

```python
send(b"DELETE / HTTP/1.1\r\nHost: x\r\n\r\n")             # unsupported method
send(b"GET / HTTP/1.0\r\nHost: x\r\n\r\n")                # wrong version
send(b"GET index.html HTTP/1.1\r\nHost: x\r\n\r\n")       # path without leading slash
send(b"GET /a b HTTP/1.1\r\nHost: x\r\n\r\n")             # space inside the path

hdrs16 = b"".join(b"h%d: v\r\n" % i for i in range(16))
hdrs17 = b"".join(b"h%d: v\r\n" % i for i in range(17))
send(b"GET / HTTP/1.1\r\n" + hdrs16 + b"\r\n")            # exactly at the cap
send(b"GET / HTTP/1.1\r\n" + hdrs17 + b"\r\n")            # one over
```

**observed:**

| payload | response |
|---|---|
| `DELETE / HTTP/1.1` | `400 Bad Request` |
| `GET / HTTP/1.0` | `400 Bad Request` |
| `GET index.html HTTP/1.1` | `400 Bad Request` |
| `GET /a b HTTP/1.1` | `400 Bad Request` |
| 16 headers | `200 OK` |
| 17 headers | `400 Bad Request` |

16 passes and 17 fails: the cap is exact, not approximate.

**what protects us.** a byte by byte finite state machine. each state accepts only what's legal next and everything else drops to `STATE_ERROR`:

```c
case STATE_METHOD:
    if (c == ' ')
    {
        buffer[i] = '\0';
        request->method = start;
        // validate method token early to reject unsupported methods
        if (!(strcmp(request->method, "GET") == 0 || strcmp(request->method, "POST") == 0))
        {
            state = STATE_ERROR; // unsupported method
        }
        ...
```

why the `/a b` case dies: `STATE_PATH` ends at the first space, so the path is `/a`. then `STATE_VERSION` collects `b HTTP/1.1` up to the `\r\n` and compares the whole thing against the literal `"HTTP/1.1"`:

```c
if (strcmp(start, "HTTP/1.1") != 0)
{                        // validate that the HTTP version is "HTTP/1.1", which is required for valid HTTP requests
    state = STATE_ERROR; // invalid HTTP version
    break;
}
```

`sscanf("%s %s %s")` would have happily split that line into three tokens and moved on with a wrong picture of the request. the state machine can't be talked into that because it never "splits and hopes": each byte either advances a legal transition or kills the parse.

the header flood is capped before the allocation, not after:

```c
const int MAX_HEADERS = 16;
...
case STATE_HEADER_KEY:
    if (c == ':')
    {
        if (header_count >= MAX_HEADERS)
        {
            state = STATE_ERROR;
            break;
        }
        ...
        Header *new_header = malloc(sizeof(Header));
        if (new_header == NULL)
        {
            state = STATE_ERROR;
            break;
        }
```

order matters: check the count, then `malloc`, then check `malloc` didn't return `NULL`. each header costs one heap node, so the cap bounds the memory a single request can make the server allocate. and every exit path (success or failure) calls `free_headers(request.headers)` before the slot is recycled, so a rejected request can't leak the nodes it already built.

one honest footnote: since the buffer is capped at 1023 bytes (test 5), a request can't hold more than a hundred or so headers anyway. `MAX_HEADERS` is the explicit rule, the buffer is the backstop.

a path with odd bytes is not rejected: `GET /a%20b?x=1&y=<script>` returned `200` and the log shows `path=/a%20b?x=1&y=<script>`. the parser checks that the path starts with `/`, nothing more. that's fine for a server that serves no files, but it means the path is raw, undecoded, attacker controlled text.

---

## 7. test 5: oversized input and buffer exhaustion

**what it is.** every connection gets a fixed `char buffer[BUFFER_SIZE]` of 1024 bytes. an attacker who sends more than that is trying to overflow it, or to make the server grow it without limit.

**reproduce:**

```python
send(b"A" * 1500)                                           # no \r\n\r\n at all
send(b"A" * 1023, wait=1)                                   # fills the buffer exactly
send(b"A" * 1023 + b"B", wait=1)                            # one byte past
send(b"GET / HTTP/1.1\r\nX: " + b"A" * 1100 + b"\r\n\r\n")  # one huge header
send(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5000\r\n\r\n" + b"B" * 2000)
```

**observed:**

| payload | result |
|---|---|
| 1500 `A` | `400 Bad Request`, then `<<connection reset by peer>>` |
| 1023 `A` | `<<still open>>`, no response |
| 1024 `A` | `400 Bad Request`, then `<<connection reset by peer>>` |
| one 1100 byte header | `400 Bad Request`, then `<<connection reset by peer>>` |
| `Content-Length: 5000` with 2000 body bytes | `400 Bad Request`, then `<<connection reset by peer>>` |

the exact boundary is the interesting part. 1023 bytes sits quietly, 1024 gets a `400`. the buffer is 1024 bytes, but the server only ever fills 1023 of them. the last byte is reserved for the terminating `'\0'`.

**what protects us.** the guard sits before the `read()`, not after it:

```c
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
```

`read()` is only ever asked for `space_left` bytes, so it physically can't write past the end of the array. the `- 1` isn't decoration: `request_is_complete()` runs `strstr` and `strtol` over this buffer, and those functions stop at `'\0'`. without the reserved byte, a full buffer has no terminator, and string functions run off the end into whatever sits next in memory. this is the same bug class as the phase 1 server (see `build-phases.md`).

two cases worth reading closely:

- **the 1100 byte header**: the first `read()` gets 1023 bytes with no `\r\n\r\n` inside, so the request is "incomplete". the next wakeup finds `space_left == 0` and the guard above fires. the `header_end_offset + 2 >= BUFFER_SIZE` check inside `request_is_complete()` is a second guard for the same problem, but with the read cap in place it can't be reached: `strstr` can only find a blank line within the first 1023 bytes. i didn't trigger it in testing and i'm not claiming i did. it's a backstop.
- **`Content-Length: 5000`**: the number itself is legal (`< INT_MAX`), so the framing check says "incomplete, keep reading". it's the buffer limit that ends it, not a policy on body size. practical consequence: any request over 1023 bytes total, even a legitimate one, gets a `400`.

why the `<<connection reset by peer>>` after the `400`: when `close()` is called on a socket that still has unread bytes in its receive queue, linux sends a tcp `RST` instead of a normal `FIN`. here the client had sent more than the server read, so those leftover bytes forced the reset. in these runs the client received the `400` first and then the reset. a client can lose the `400` depending on timing, since a `RST` lets the peer discard data it hasn't read yet. for an attacker that's irrelevant. for a buggy but honest client it's worth knowing.

---

## 8. test 6: slowloris and idle socket starvation

**what it is.** slowloris doesn't send anything malformed. it opens a connection, sends a partial request, and then goes quiet. a server that dedicates a thread, or blocks, per connection runs out of capacity while the attacker spends almost no bandwidth.

in the phase 1 server this was fatal. i rebuilt that server from my phase 1 notes (adding the two includes the notes were missing, `unistd.h` and `arpa/inet.h`) and reproduced it: one silent client and a second client's `curl -m 3` timed out (`exit 28` after `3.0s`), then worked the instant the silent client disconnected. `accept()` and `read()` both block, so one stalled socket held the whole server hostage.

### 6a. other clients keep getting served while sockets stall

**reproduce:** hold two stalled connections open and request a page meanwhile:

```python
import socket
a = socket.create_connection(("127.0.0.1", 8080))
a.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n")      # partial: no final blank line
```

```bash
curl -s -m 2 -w '  [http %{http_code} in %{time_total}s]\n' http://127.0.0.1:8080/during-slowloris
```

**observed:**

```text
Hello, World!  [http 200 in 0.000323s]
```

0.3 ms, with stalled sockets open. the stalled clients cost a table slot each, not the server's attention.

**what protects us.** both the listener and every accepted socket are non blocking, and one `epoll` instance watches all of them. a silent socket produces no readiness event, so the loop never even looks at it:

```c
if (set_nonblocking(client_fd) == -1)
{
    close(client_fd);
    continue;
}
```

### 6b. the idle reaper

**reproduce:** send a partial request and watch the socket:

```python
import socket, time
t0 = time.time()
s = socket.create_connection(("127.0.0.1", 8080))
s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n")
for _ in range(8):
    time.sleep(1)
    s.settimeout(0.05)
    try:
        print("t=%.1f recv -> %r" % (time.time() - t0, s.recv(10)))
        break
    except socket.timeout:
        print("t=%.1f still open" % (time.time() - t0))
```

**observed:**

```text
t=0.0 sent partial request, no final CRLF
t=1.1 still open
t=2.1 still open
t=3.2 still open
t=4.2 still open
t=5.3 still open
t=6.3 recv -> b''
```

and in the server log:

```text
Closing idle connection on fd=6 (Slowloris timeout)
```

`recv` returning `b''` means the server closed its side cleanly. it died at about 6.3 s, not 5.0 s. that's the code working as written, and the reason is worth understanding: `time()` returns whole seconds, the comparison is a strict `>`, and the sweep only runs once per `epoll_wait` pass. a silent socket dies somewhere between a bit over 5 and about 7 seconds after its last byte.

**what protects us.** two pieces. the timestamp is refreshed only when real bytes arrive:

```c
conn->last_active = time(NULL);
conn->bytes_read += bytes_read;
```

and a sweep runs on every loop pass:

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

why the `1000` in `epoll_wait(epoll_fd, ready_events, MAX_EVENTS, 1000)` is the load bearing detail: with a timeout of `-1` (wait forever), a server whose clients are *all* silent would sleep inside `epoll_wait` indefinitely, and the sweep below it would never run. the 1000 ms timeout is a heartbeat: at least once per second the loop wakes with or without events and gets to do housekeeping. the attack that stops all events is exactly the one that needs the heartbeat.

### 6c. the connection table fills up, and recovers

`connections` is indexed by file descriptor, and a descriptor at or above `MAX_CONNECTIONS` (1024) is refused:

```c
if (client_fd >= MAX_CONNECTIONS)
{
    close(client_fd);
    continue;
}
```

**reproduce:** open 1100 idle connections, wait half a second, count, request a page, wait for the reaper, count again:

```python
socks = [socket.create_connection(("127.0.0.1", 8080)) for _ in range(1100)]
```

**observed:**

```text
t=2.1s opened 1100 connections, sent nothing
t=2.6s held open by server: 1019, closed by server: 81
t=2.6s curl while table is full: ' [http 000]\n' exit 56
t=8.6s held open by server: 0, closed by server: 1100
t=8.6s curl after reaper: 'Hello, World! [http 200]\n' exit 0
```

and the log showed `Closing idle connection` exactly 1019 times.

where does 1019 come from: the table is indexed by descriptor number and the process had already used descriptors `0` to `4` (stdin, stdout, stderr, the listening socket, the epoll instance). descriptors `5` through `1023` are 1019 usable slots. the other 81 connections got descriptors `1024` and up, and were closed on the spot. `MAX_CONNECTIONS` is a descriptor ceiling, not a count of clients.

while the table is full, a new client is turned away (`curl` exit `56`, a reset), and about six seconds later the reaper has emptied every slot and the next request works. the failure is bounded and self healing, but it's real: 1019 silent sockets are enough to lock honest clients out for as long as the attacker keeps reconnecting. that's a saturation attack, and an idle timeout alone can't prevent it. what it guarantees is that nobody holds a slot for free forever.

the table itself is a plain local array in `main()` of 1048 bytes per slot, so 1,073,152 bytes in total (measured with `sizeof`), which sits comfortably inside the default 8 MB stack. fixed size, no `malloc`, so there's nothing to leak and nothing to grow.

---

## 9. test 7: abrupt disconnects and `SIGPIPE`

**what it is.** clients vanish. a phone loses signal, a script gets killed, an attacker sends a request and slams the connection shut with a `RST`. if the server writes to a socket the peer already killed, the kernel can deliver `SIGPIPE`, and the default action for `SIGPIPE` is to terminate the process. one rude client would take down every other client.

**reproduce part 1: reset connections, then check the server is alive:**

```python
import socket, struct
for _ in range(5):
    s = socket.create_connection(("127.0.0.1", 8080))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    s.sendall(b"GET /rst HTTP/1.1\r\nHost: x\r\n\r\n")
    s.close()
print(send(b"GET /alive HTTP/1.1\r\nHost: x\r\n\r\n"))
```

`SO_LINGER` with `(on=1, timeout=0)` makes `close()` send an immediate `RST` instead of a graceful `FIN`. that's the "rude" disconnect.

**observed:**

```text
sent 5 requests then RST
follow up: b'HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nHello, World!'
```

**what protects us.** the defense is one line in `main()`, before the loop starts:

```c
/* A write to a peer-closed TCP socket can raise SIGPIPE. Ignoring it makes
 * write() report an error instead, so the process can continue serving. */
signal(SIGPIPE, SIG_IGN);
```

and the read side treats every kind of ending as a normal cleanup, never an abort:

```c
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
```

`bytes_read == 0` is a polite `FIN` (peer finished). `bytes_read < 0` with `EAGAIN` means "nothing there right now, not an error" (the non blocking contract). any other negative is a real failure (`ECONNRESET` for a `RST`), so log it and release the slot. all three leave the process running.

### the part i expected to prove and couldn't

i wanted to show the server dying without that line. i built a copy with `signal(SIGPIPE, SIG_IGN);` deleted (`grep -v`), then opened the race window on purpose with a small `LD_PRELOAD` shim that sleeps 300 ms before every `write()` to a socket, so a `RST` could land between the server's `read()` and its `write()`:

```c
#define _GNU_SOURCE
#include <dlfcn.h>
#include <unistd.h>
/* test shim: sleep 300 ms before every write() to a socket fd (fd > 2),
   so a peer rst can land between the server's read() and its write() */
ssize_t write(int fd, const void *buf, size_t n) {
    static ssize_t (*real)(int, const void *, size_t);
    if (!real) real = dlsym(RTLD_NEXT, "write");
    if (fd > 2) usleep(300000);
    return real(fd, buf, n);
}
```

```bash
gcc -shared -fPIC -o delay_write.so delay_write.c -ldl
LD_PRELOAD=$PWD/delay_write.so ./server_without_sig_ign
```

then a client that sends a full request and resets 100 ms later. **the server without the line survived**, and so did the real one. both answered the next request normally.

the reason is in how linux reports errors on a socket. when a `RST` arrives, the socket stores a pending error (`ECONNRESET`). the *first* `write()` after that returns the pending error and clears it. only a *second* `write()` finds a socket with no pending error but a dead connection, and that's when `SIGPIPE` fires. this server writes exactly once per connection, then closes, so the signal is unreachable in v1. a standalone demo shows the real mechanism, with two writes to a reset socket:

```python
import socket, struct, signal, sys, time
if sys.argv[1] == "default":
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)   # what a c program gets by default
else:
    signal.signal(signal.SIGPIPE, signal.SIG_IGN)   # what server.c does
ls = socket.socket(); ls.bind(("127.0.0.1", 0)); ls.listen(1)
c = socket.create_connection(ls.getsockname())
srv, _ = ls.accept()
c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
c.close()
time.sleep(0.2)
for n in (1, 2):
    try:
        srv.send(b"x" * 10); print("write %d: ok" % n, flush=True)
    except OSError as e:
        print("write %d: %s" % (n, e.strerror), flush=True)
print("still alive after both writes", flush=True)
```

```text
== SIGPIPE default
write 1: Connection reset by peer
exit status: 141
== SIGPIPE ignored
write 1: Connection reset by peer
write 2: Broken pipe
still alive after both writes
exit status: 0
```

exit status `141` is `128 + 13`: the shell's way of saying "killed by signal 13", and `SIGPIPE` is signal 13 (a number you just have to memorize). with the signal ignored, the same second write returns `EPIPE` ("Broken pipe") as an ordinary error and the program carries on.

so the honest reading: `SIG_IGN` is insurance, not the thing that saved the day in these tests. it matters the moment anything writes twice to one socket (a response in two `write()` calls, a header then a body, a log line to the socket), or any `read()` consumes the pending error before a write. the cost of the line is zero and the failure it prevents is "one rude client kills the server", so it stays.

---

## 10. what v1 does not cover

this is the section that keeps the rest honest. these are real edges i found by testing the code, not by assuming it.

| edge | what happens | observed | why it falls outside v1 |
|---|---|---|---|
| header names matched case sensitively in `parse_request` | `request_is_complete` finds `Content-Length` with `strncasecmp`, but `parse_request` compares with `strcmp(..., "Content-Length")` and `strcmp(..., "Transfer-Encoding")`. `transfer-encoding: chunked` together with a `Content-Length` returns `200`. lowercase `content-length: 4` is used to wait for the body, then the parser says `Body: (no body)`. a `Content-Length` plus a lowercase `content-length` passes the duplicate check | all three returned `200 OK`. log: `Header: transfer-encoding: chunked`, `Body: abcd`; `Header: content-length: 4`, `Body: (no body)` | http header names are case insensitive, so this is a real gap in the smuggling defense. it doesn't become a desync on this server alone because every connection is closed after one response, so leftover bytes can't turn into a second request. but a proxy in front that honors the lowercase header would disagree with this server about the body, which is the exact situation the exact case checks were meant to refuse. the fix is a case insensitive comparison (`strcasecmp`) in `parse_request`, same as the framing function already uses |
| the idle timer measures silence, not total time | a client sending one byte every 3 seconds resets `last_active` each time and is never reaped | bytes at `t=0,3,6,9,12,15`, connection still open at `t=15` | there is no absolute deadline per request. the buffer caps how much one connection can hold (1023 bytes), but a patient attacker can keep up to 1019 slots occupied indefinitely |
| the table can be saturated | 1019 idle connections lock honest clients out while the attacker keeps reconnecting | test 6c | no per source address limit, no priority for older or active connections |
| a nul byte hides the rest of the buffer | `request_is_complete` calls `strstr` on the buffer, which stops at `'\0'`. a valid `GET` with a `\x00` as its first byte is never seen as complete | `send(b"\x00GET / HTTP/1.1\r\nHost: x\r\n\r\n")` stayed `<<still open>>` | no data is read out of bounds and nothing crashes. by the code, the idle sweep is the only thing that ends it (i observed it still open, not the eventual reap) |
| anything over 1023 bytes is rejected | legitimate big requests get `400` | test 5 | fixed buffer by design, no dynamic growth |
| raw text from the wire reaches stdout | `parse_request` prints `HTTP Version: %s` *before* checking it, so a rejected request still gets logged. valid requests then print every header value with `printf("Header: %s: %s\n", ...)`, unsanitized | `GET /a b HTTP/1.1` was answered with `400` and the log still shows `HTTP Version: b HTTP/1.1` | the strings are nul terminated and bounded by the 1023 byte read cap, so this isn't an overflow. but a header (or a bad version) can carry terminal escape sequences or fake log lines (log injection). "validated" means method, path prefix, version and framing, not the header contents |
| the header value parser assumes exactly one byte after the colon | `STATE_HEADER_KEY` sets `start = buffer + i + 2`, which skips the colon and one space without checking that it was a space. http allows zero spaces there | `Host:example` is logged as `Header: Host: xample` (first byte lost). `Content-Length:4` returns `400` because the value became empty and `strtol` found no digits | the second one fails closed, which is the safe direction. the first one only mangles a log line. it's a strictness gap, a valid request rejected or a value clipped, not a way to sneak a request past the framing checks |
| response `write()` results aren't checked | a failed or partial write is ignored | read from the code | fine for ~60 byte responses on a fresh socket. a larger response would need an output buffer and `EPOLLOUT` handling |
| no keep alive, no chunked bodies, no other methods | `HEAD`, `PUT`, `Transfer-Encoding: chunked` all get `400` | tests 3 and 4 | a deliberate subset: less protocol, less attack surface |

the project's defensive claims are the ones in sections 4 through 9. this table is the fence around them.

---

## 11. verification checklist

| # | check | input | expected | observed |
|---|---|---|---|---|
| 1 | valid `GET` | `curl http://127.0.0.1:8080/hello` | `200`, `Hello, World!` | pass |
| 2 | valid `POST` with body | `curl -X POST -d 'name=mark'` | `200`, log shows `Body: name=mark` | pass |
| 3 | request split across 4 segments | `Ho` / `st: x\r\nContent-Len` / `gth: 10\r\n\r\nabcde` / `fghij` | nothing until the last byte, then `200` | pass |
| 4 | `Content-Length` + `Transfer-Encoding` | both headers, body `abcd` | `400` | pass |
| 5 | `Transfer-Encoding: chunked` alone | chunked body | `400` | pass |
| 6 | duplicate `Content-Length` | two identical headers | `400` | pass |
| 7 | negative `Content-Length` | `-5` | `400` | pass |
| 8 | non numeric `Content-Length` | `12abc` | `400` | pass |
| 9 | overflowing `Content-Length` | `99999999999` | `400` | pass |
| 10 | `Content-Length` as the last header | valid, with body | `200` | pass |
| 11 | unsupported method | `DELETE` | `400` | pass |
| 12 | wrong version | `HTTP/1.0` | `400` | pass |
| 13 | path without `/` | `GET index.html` | `400` | pass |
| 14 | space inside path | `GET /a b HTTP/1.1` | `400` | pass |
| 15 | 16 headers | at the cap | `200` | pass |
| 16 | 17 headers | one over | `400` | pass |
| 17 | 1500 bytes, no blank line | `A` * 1500 | `400`, then connection reset | pass |
| 18 | exactly 1023 bytes | `A` * 1023 | no response, stays open | pass |
| 19 | 1024 bytes | `A` * 1024 | `400` | pass |
| 20 | 1100 byte header | single huge header | `400` | pass |
| 21 | `Content-Length: 5000`, 2000 body bytes | buffer fills first | `400` | pass |
| 22 | stalled socket, other client | partial request held open, `curl` | `200` in under 1 ms | pass |
| 23 | idle reaper | partial request, silence | closed in 5 to 7 s, log line printed | pass (closed at 6.3 s) |
| 24 | table cap | 1100 idle connections | 1019 held, 81 refused, all reaped, service restored | pass |
| 25 | reset after full request, x5 | `SO_LINGER (1,0)` | server alive, next request `200` | pass |
| 26 | write after reset, real server and a copy without `SIG_IGN` | `LD_PRELOAD` delay shim | both survive (single write, no `SIGPIPE`) | pass, signal unreachable with one write |
| 27 | two writes to a reset socket | standalone demo | default dies (`141`), ignored gives `EPIPE` | pass |
| 28 | lowercase `transfer-encoding` + `Content-Length` | smuggling variant | rejected | **fail, returned `200`** (section 10) |
| 29 | `Content-Length` + lowercase `content-length` | duplicate check variant | rejected | **fail, returned `200`** (section 10) |
| 30 | trickle, 1 byte per 3 s | slowloris variant | reaped | **fail, stayed open** (section 10) |
| 31 | no space after the header colon | `Host:example`, `Content-Length:4` | value `example`, valid body accepted | **mismatch**: value clipped to `xample`, `Content-Length:4` gets `400` (section 10) |

27 of 31 behaved as designed. the four that didn't are the edges in section 10, and they're the most useful rows in the table: they mark exactly where the parser's guarantees stop.
