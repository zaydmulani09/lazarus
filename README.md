# lazarus

![demo](docs/demo.gif)

lazarus takes an ELF core dump of a dead Linux process and turns it back into a running process. A server crashes, you run `lazarus core`, and `redis-cli GET key` answers with the data that was in the dead process.

It works on cores written by the kernel (`core_pattern`), by `gdb`'s `gcore`, by `systemd-coredump`, and by its own `lazarus dump`. It rebuilds the address space at the original addresses, restores every thread's registers and FPU state, gives the process back its pid and thread ids when they are free, re-creates listening sockets, files, pipes and epoll sets at the same fd numbers, and decides where execution should continue: a server killed while blocked in `epoll_wait` simply re-enters it, and a server that segfaulted inside a request handler gets the handler's frames dropped and continues in its event loop.

The demo above is a real recording (`scripts/demo.sh`): redis 7.0.15 holding 100,002 keys is killed with `SIGSEGV` and brought back from the core file with its data and pid; then a C server that dereferences NULL while serving 40 back-to-back requests is revived by the core_pattern hook in under 5 ms, and none of the requests fail.

## Install

Linux on x86_64 only. You need root (ptrace, `pidfd_getfd`, `clone3` with `set_tid`, `PR_SET_MM_MAP`).

```
git clone https://github.com/zaydmulani09/lazarus
cd lazarus
cargo build --release
sudo install target/release/lazarus /usr/local/bin/
```

`gdb` is only needed if you want to make cores with `gcore`.

## Quick start

`scripts/demo.sh` runs what you see in the recording. It needs gcc, redis and netcat, and it changes `kernel.core_pattern` for the second half and puts it back at the end, so use a test machine or a VM.

```
sudo apt-get install -y gcc redis-server netcat-openbsd
sudo sysctl -w kernel.core_pattern=core
sudo bash scripts/demo.sh
```

If your cores already go to `systemd-coredump` or `apport`, the `sysctl` line replaces that until the next reboot.

## Usage

```
lazarus [restore] CORE [options]   bring the dead process back
lazarus inspect CORE               show threads, backtraces and the resume plan
lazarus capture PID [-o FILE]      record a running process's fds and signal handlers
lazarus dump PID [-o CORE] [--kill]
                                   write an ELF core plus fd manifest of a live process
lazarus install [-d DIR] [-m NAME]... [-r] [-k]
                                   route kernel core dumps through lazarus (sets core_pattern)
lazarus uninstall [-d DIR]         put the previous core_pattern back
```

### A core file is missing half the process

An ELF core holds memory, registers and the list of mapped files. It does not hold file descriptors, epoll registrations or signal handlers, and a server is useless without its listening socket. lazarus gets that information from one of four places:

1. a manifest written by `lazarus capture PID` while the process was healthy (fds stay stable for a server, so this can be done once at startup),
2. a manifest written by `lazarus dump` or by the `lazarus install` core_pattern hook at the moment of the crash,
3. the `COREDUMP_OPEN_FDS` field that `systemd-coredump` stores in the journal (`--systemd-fds FILE`),
4. `--fd` flags on the command line.

A manifest named `CORE.lazarus.json` or `lazarus-PID.json` next to the core is picked up on its own.

### Kernel core, crash inside a request handler

```
$ ./kvserver --port 22120 --threads 1 &
$ lazarus capture $!
lazarus: wrote lazarus-1663.json: 5 fds, 4 signal handlers, 2 threads
$ printf 'CRASH\n' | nc -q1 127.0.0.1 22120
Segmentation fault      (core dumped) ./kvserver --port 22120 --threads 1
$ lazarus inspect core
core:     core
process:  pid 1663 (kvserver) uid 0 gid 0
command:  ./kvserver --port 22120 --threads 1
signal:   11 code 1 addr 0x0
memory:   27 segments, 10.7 MiB mapped, 8.5 MiB in core, 15 mapped files

thread 1663 rip 0x5605d2c2d390 rsp 0x7ffc53af4370
  #0  0x5605d2c2d390 poke.constprop.0+0x0 (kvserver)
  #1  0x5605d2c2d3a9 0x33a9 (kvserver)
  #2  0x5605d2c2cf13 on_readable+0x63 (kvserver)
  #3  0x5605d2c2d056 event_loop+0x96 (kvserver)
  #4  0x5605d2c2c765 main+0x215 (kvserver)
  #5  0x7fc7ff22a1ca fn@0x2a150+0x7a (libc.so.6)
  #6  0x7fc7ff22a28b __libc_start_main+0x8b (libc.so.6)
  #7  0x5605d2c2c855 _start+0x25 (kvserver)
  resume: signal 11 (code 1): dropped 3 frames, returning 0 from on_readable+0x63 (kvserver) into event_loop+0x96 (kvserver)

thread 1666 rip 0x7fc7ff298b41 rsp 0x7fc7ff1fed60 in syscall 219 (restart_syscall) rax=-516
  #0  0x7fc7ff298b41 fn@0x98a60+0xe1 (libc.so.6)
  #1  0x7fc7ff29ba5e pthread_cond_timedwait+0x23e (libc.so.6)
  #2  0x5605d2c2ca33 ticker+0x83 (kvserver)
  #3  0x7fc7ff29c874 fn@0x9c4f0+0x384 (libc.so.6)
  #4  0x7fc7ff329b0c fn@0x129b05+0x7 (libc.so.6)
  resume: interrupted restart_syscall, returning EINTR
$ lazarus core
lazarus: core of pid 1663 (kvserver), 2 threads, 26 mappings, fd manifest ./lazarus-1663.json
  thread 1663: signal 11 (code 1): dropped 3 frames, returning 0 from on_readable+0x63 (kvserver) into event_loop+0x96 (kvserver)
  thread 1666: interrupted restart_syscall, returning EINTR
  fd 3: listening tcp 127.0.0.1:22120
  fd 4: epoll watching 1 fds
lazarus: pid 1663 is running again with its original pid (2 threads, 10.7 MiB mapped, 0.2 MiB copied from core, 15 files remapped) in 10.0 ms
$ printf 'GET name\nINCR\n' | nc -q1 127.0.0.1 22120
lazarus
2
```

`kvserver` is the small epoll server in `tests/servers/kvserver.c`. Its `CRASH` command writes through a NULL pointer three calls below the event loop.

### A Python interpreter

CPython's `http.server` is single threaded and keeps its listening socket on fd 3, so one flag is enough. `tests/servers/pyserver.py` keeps a dict and a 50,000 item list in memory:

```
$ python3 pyserver.py 22121 &
$ curl -s "127.0.0.1:22121/set?name=lazarus"; curl -s "127.0.0.1:22121/fill?n=50000"
{"ok": true}{"ok": 50000}
$ kill -SEGV $!
Segmentation fault      (core dumped) python3 pyserver.py 22121
$ lazarus core --fd 3=listen:127.0.0.1:22121,block
lazarus: pid 1893 is running again (was 1881) (1 threads, 45.4 MiB mapped, 20.8 MiB copied from core, 96 files remapped) in 45.7 ms
$ curl -s 127.0.0.1:22121/stats
{"pid": 1893, "hits": 3, "keys": 1, "big": 50000}
```

The interpreter, its heap and the objects in it carry on as if nothing happened; the pid changed in this run because `/proc/1881` still existed when lazarus started, and lazarus only reuses a pid that is free.

### gcore, no manifest, fds given by hand

```
$ gcore -o core $PID
$ kill -9 $PID
$ lazarus core.2162 --fd 3=listen:127.0.0.1:6380 --fd 4=epoll:3
lazarus: core of pid 2162 (kvserver), 1 thread, 22 mappings
  thread 2162: restarting syscall 232 (epoll_wait)
  fd 3: listening tcp 127.0.0.1:6380
  fd 4: epoll watching 1 fds
  note: no manifest: SIGPIPE set to ignored (use --keep-sigpipe to leave it default)
lazarus: pid 2162 is running again with its original pid (1 threads, 2.7 MiB mapped, 0.1 MiB copied from core, 15 files remapped) in 7.1 ms
```

`--fd` understands `listen:HOST:PORT`, `listen:unix:PATH`, `udp:HOST:PORT`, `epoll:FD[/EVENTS[/DATA]][+FD...]`, `file:PATH[@OFFSET]`, `dead-tcp`, `eventfd`, `pipe-eof`, `null` and `inherit`. Sockets are made non-blocking unless you append `,block`.

### lazarus dump

`lazarus dump` freezes a live process, writes a standard ELF core that gdb can read, and writes the manifest next to it.

```
$ lazarus dump $PID -o snap --kill
lazarus: wrote snap (3 threads, 28 segments, 0.2 MiB of memory) and snap.lazarus.json in 12.0 ms, process killed
$ lazarus snap
lazarus: core of pid 2229 (kvserver), 3 threads, 28 mappings, fd manifest snap.lazarus.json
  thread 2229: restarting syscall 232 (epoll_wait)
  thread 2231: restarting syscall 202 (futex)
  thread 2232: restarting syscall 202 (futex)
  fd 3: /tmp/lz/readme/server.log at offset 6
  fd 4: listening tcp 127.0.0.1:6380
  fd 5: epoll watching 1 fds
lazarus: pid 2229 is running again with its original pid (3 threads, 18.7 MiB mapped, 0.2 MiB copied from core, 15 files remapped) in 14.1 ms
```

### Bring processes back automatically

`lazarus install` points `kernel.core_pattern` at lazarus. When a matching process crashes, the hook records its fds from `/proc` while the kernel is still writing the core (the process cannot exit until the core is read), saves the core, and with `-r` restores it as soon as the old pid is free. With `-k` it also takes a duplicate of each listening socket through `pidfd_getfd`, so the socket never closes: clients that connect during the crash wait in the accept queue instead of getting "connection refused".

```
$ sudo lazarus install -d /var/lib/lazarus -m kvd -r -k
lazarus: core_pattern is now |/usr/local/bin/lazarus handler -d /var/lib/lazarus -m kvd -r -k %P
$ cat /var/lib/lazarus/lazarus.log
pid 32537 (kvd) dumped 540672 bytes to /var/lib/lazarus/core.32537, 6 fds recorded, 1 listening sockets kept open
pid 32537 revived as 32537 after 4.6 ms
$ sudo lazarus uninstall -d /var/lib/lazarus
lazarus: core_pattern restored to core
```

`-m` takes a comm name, an executable name or a full path and can be repeated. Processes that do not match are handled the way the plain `core` pattern would: if their core size limit is above zero, the core goes to `core` in their working directory, otherwise it is dropped. The kernel limits `core_pattern` to 127 bytes, so keep the directory short.

### systemd-coredump

```
coredumpctl dump $PID -o core
journalctl -o json COREDUMP_PID=$PID | python3 -c 'import json,sys; print(json.loads(sys.stdin.readline())["COREDUMP_OPEN_FDS"])' > fds.txt
lazarus core --systemd-fds fds.txt --fd 3=listen:127.0.0.1:6380
```

systemd records file paths, offsets, flags and epoll registrations, but not socket addresses, so listening sockets still need an `--fd` flag. Other sockets become dead connections.

## How it works

1. **Parse the core.** `PT_LOAD` segments, `NT_PRSTATUS` per thread (general registers, blocked signal mask), `NT_PRFPREG` and `NT_X86_XSTATE`, `NT_FILE` (which file backs which range), `NT_AUXV`, `NT_PRPSINFO` and `NT_SIGINFO`.
2. **Decide where each thread resumes.** A thread that was blocked in a system call gets its instruction pointer moved back two bytes onto the `syscall` instruction with `rax` set to the original call number, so `epoll_wait`, `accept`, `poll` or `futex` simply start again (`restart_syscall` gets `EINTR`, since its kernel-side state is gone). If the core shows a synchronous fault (`SIGSEGV`, `SIGBUS`, `SIGILL`, `SIGFPE` raised by the CPU, or `SIGABRT` from `abort()`), either in `NT_SIGINFO` or in a signal frame further up the stack (redis catches `SIGSEGV`, prints its report and re-raises from inside the handler), lazarus unwinds the stack with the `.eh_frame` call frame information of each mapped object (via `gimli`), crossing signal frames by reading the saved `ucontext`. It walks outwards until it finds a function that can reach `epoll_wait`, `poll`, `select` or `accept`, found by scanning its machine code for calls into the PLT and resolving them through the dynamic relocations, up to two levels of internal calls deep. It then makes the frame just inside that function return 0, with all callee-saved registers recovered by the unwinder, and restores the signal mask that was in effect before the signal.
3. **Prepare file descriptors in lazarus itself.** Listening TCP, UDP and unix sockets are bound again with the original options (`SO_REUSEPORT`, `IPV6_V6ONLY`, backlog). Connections whose peer is gone become sockets whose peer has already closed, so the server reads EOF and cleans up. Pipes and socket pairs that had both ends in the process become new pairs. Files are reopened at their saved offset. eventfd, timerfd and signalfd are recreated from their fdinfo.
4. **Fork a stub with `clone3`.** When the original pid and thread ids are free it asks for them with `set_tid`. The stub moves every prepared fd to its final number, adds the saved epoll registrations with the original numbers and data, unregisters glibc's rseq area, maps one page of code (`syscall; int3`) at an address that no target mapping uses, and stops itself.
5. **Rebuild the address space from outside.** lazarus drives the stub with ptrace and runs system calls inside it from that page: unmap everything else, then `mmap` each file range from the file named in `NT_FILE` (with protections from the core or from the ELF program headers when gcore left a range out), anonymous ranges with `MAP_FIXED`, the stack with `MAP_GROWSDOWN`. Bytes from the core are written through `/proc/PID/mem`, skipping pages that are all zero or identical to the file, so shared library text stays shared. With `--lazy`, anonymous ranges are instead mapped copy-on-write straight from the core file. The vdso is placed back at its old address with `arch_prctl(ARCH_MAP_VDSO_64)`, and `prctl(PR_SET_MM_MAP)` restores the heap bounds, argv and environment ranges, the auxiliary vector and `/proc/PID/exe`.
6. **Recreate threads and per-thread kernel state.** Each extra thread is created with `clone3` (again with its original id when possible), gets its glibc rseq area registered again, its `set_tid_address`, its alternate signal stack and its name. When the pid had to change, the thread id cached inside glibc's `struct pthread` is patched. Signal handlers from the manifest are reinstalled, resource limits and credentials are set.
7. **Let go.** The code page is unmapped, every thread gets its final registers and XSAVE state through `PTRACE_SETREGSET`, and lazarus detaches.

## Measured results

All numbers were taken on the build machine: Linux 6.18 (Firecracker VM, 4 vCPUs), glibc 2.39, redis 7.0.15, Python 3.13. Times are what lazarus reports, from opening the core to detaching from the running process.

Restore time against heap size for `kvserver` (cores from `lazarus dump`, median of 5 runs, `scripts/bench.sh`):

| keys | heap RSS | core size | restore (copy) | restore (`--lazy`) | state identical |
|---|---|---|---|---|---|
| 0 | 2 MiB | 1 MiB | 5.6 ms | 4.4 ms | yes |
| 100,000 | 11 MiB | 10 MiB | 10.1 ms | 6.2 ms | yes |
| 1,000,000 | 93 MiB | 92 MiB | 65.2 ms | 6.0 ms | yes |
| 3,000,000 | 307 MiB | 306 MiB | 146.3 ms | 4.1 ms | yes |

"State identical" means a digest over every key and value matched before the dump and after the restore.

Other programs:

| program | core | restore (copy) | restore (`--lazy`) |
|---|---|---|---|
| redis 7.0.15, 1,000,000 keys, 158 MiB RSS, kernel core after `SIGSEGV` | 198 MiB | 130 to 148 ms | 23 to 28 ms |
| CPython 3.13 `http.server` with a 50,000 item list, kernel core | 23 MiB | 42 to 46 ms | |

With the core_pattern hook installed with `-r -k`, `kvserver` was back 4.6 to 8.4 ms after the kernel finished handing over the core. In the integration test a client thread sent requests in a loop on new connections while the server segfaulted: 19,961 requests answered, 0 refused, 0 failed.

## Limits

- x86_64 Linux only. The core must come from the same kernel build: the vdso is mapped from the running kernel, and lazarus warns when its bytes differ from the vdso in the core.
- The executable and libraries must still exist at their old paths and be the same files. lazarus warns when the first page of a mapped binary differs from the copy in the core.
- Only threads that are in the core come back. Redis's crash handler cancels its `bio` threads before it re-raises the signal, so after a crash redis runs without them: lazy freeing and background `fsync` jobs pile up instead of running. Cores taken with `gcore` or `lazarus dump` keep every thread. If the main thread itself is missing from the core (a `SIGSEGV` sent with `kill` can land on any thread, and redis's handler then cancels the main thread), lazarus says so and the event loop does not come back.
- `gcore` cores of multithreaded programs can fail on glibc 2.42 or newer with Linux 6.13 or newer. gdb stops copying a thread stack at its guard page, so the core has no thread state. lazarus detects this and refuses; use `lazarus dump PID` instead.
- Kernel objects that are not in the core or the manifest are not restored: POSIX timers, inotify watches, io_uring, SysV shared memory that was not dumped, memfd contents that were not dumped, and child processes. Established TCP connections cannot be revived; their clients see the connection close.
- Unwinding out of a crashed handler drops the rest of that request. If the crash left a data structure half updated or a lock held (for example a crash inside `malloc`), the process will misbehave or hang later. lazarus cannot know; `--resume inplace` turns this off.
- Without a manifest, signal handlers are not known. SIGPIPE is set to ignored in that case because almost every server needs it; `--keep-sigpipe` turns that off.
- The process gets the original pid only when that pid and all thread ids are free. If the old process is a zombie whose parent has not reaped it, lazarus uses a new pid.
- `systemd-coredump` support was written against its documented `COREDUMP_OPEN_FDS` format and is exercised by a CI job on ubuntu-latest; I could not run that job on the build machine, which has no systemd.

## Comparison with other tools

- [CRIU](https://criu.org) checkpoints a running process into its own image format and restores it. It needs the process to be alive and stoppable at checkpoint time and cannot use a core file. lazarus borrows several of its kernel interfaces (`PR_SET_MM_MAP`, `clone3` with `set_tid`, `ARCH_MAP_VDSO_64`).
- [BackToLife](https://github.com/lukdog/backtolife) rebuilds a process from a Volatility memory image by converting it into CRIU 2.5 images. It depends on old pinned packages and is no longer maintained.
- [DMTCP](https://github.com/dmtcp/dmtcp) and CryoPID checkpoint processes that run under their own launcher or library, into their own formats.
- [smallworld](https://github.com/smallworld-re/smallworld) can load a core into an emulator for analysis; the code does not run natively again.
- gdb and `coredumpctl` read cores for debugging only. A gdb checkpoint-from-core proposal from 2005 never shipped.

## Tests

`tests/integration.rs` drives real programs: the C server built from `tests/servers/kvserver.c`, `gcore`, kernel cores from `kill -SEGV`, a NULL dereference and a failed `assert`, `lazarus dump`, `--lazy`, a new pid with threads, a unix listening socket and a timerfd, CPython's `http.server`, redis (its `DEBUG DIGEST` over the whole dataset must match before and after), a `systemd-coredump` style fd list, and the core_pattern hook under load. The hook test changes the system-wide `kernel.core_pattern`, so it only runs when `LAZARUS_TEST_CORE_PATTERN=1` is set.

```
sudo LAZARUS_TEST_CORE_PATTERN=1 cargo test --release -- --test-threads=1
```

## License

MIT, see [LICENSE](LICENSE).
