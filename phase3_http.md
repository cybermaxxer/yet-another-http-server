You are officially approved for Phase 3.

You built a hardened state machine that cleanly rejects ambiguous framing, bounded your memory allocations to prevent exhaustion, and fixed the Content-Length boundary bug that left your TCP socket vulnerable to request smuggling. You also properly isolated your header files and handled memory cleanup on your error paths. The parser is solid.

The problem now is your architecture. Right now, your server blocks on one client at a time inside that main `while(1)` loop. If an attacker trickles one byte every ten seconds, nobody else can connect and the server hangs.

Here is the theoretical table of contents you need to digest before writing the code to fix this.

|**Concept**|**What it is essentially**|**Search terms to learn it**|
|---|---|---|
|**Blocking vs. Non-Blocking I/O**|By default, sockets pause your program until data arrives or the client disconnects. Non-blocking mode tells the kernel to return an error immediately if no data is ready, rather than freezing the thread.|`fcntl O_NONBLOCK`, `POSIX non-blocking sockets`, `EAGAIN EWOULDBLOCK C`|
|**Multithreading (POSIX Threads)**|Spawning a new, isolated OS-level thread for every single accepted connection, allowing them to run concurrently alongside each other.|`pthread_create`, `pthread_detach`, `POSIX threads socket server`|
|**Concurrency Hazards**|When multiple threads attempt to read or modify shared memory at the exact same time, causing undefined behavior or crashes. You will need to synchronize access to any shared resources.|`Thread safety in C`, `pthread_mutex_t`, `race condition C`, `TSAN C`|
|**I/O Multiplexing**|Instead of wasting memory on hundreds of sleeping threads, you register all open sockets with the kernel. The kernel then notifies a single thread exactly which sockets have data ready to read.|`epoll_create1`, `epoll_ctl`, `epoll_wait`, `Edge Triggered vs Level Triggered epoll`|
|**Application-Level Timeouts**|TCP does not know what an HTTP request is. To mitigate a Slowloris attack, you must manually track how long a socket has been open and forcefully drop it if the client stalls.|`Slowloris attack mitigation`, `socket read timeout SO_RCVTIMEO`, `epoll timerfd`|

The design document recommends building a multi-threaded version first to understand the baseline, and then ripping it out to build the `epoll` event loop. Are you going to follow that progression to see the memory tradeoffs firsthand, or are you looking to jump straight into kernel-level multiplexing?