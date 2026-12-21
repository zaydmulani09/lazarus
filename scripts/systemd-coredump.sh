#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
lz="$here/target/release/lazarus"
work=$(mktemp -d)
cd "$work"
gcc -O2 -g -pthread -o lzkvd "$here/tests/servers/kvserver.c"
ulimit -c unlimited
port=22650
./lzkvd --port $port >/dev/null 2>&1 &
pid=$!
sleep 0.5
printf 'SET k from-systemd\nINCR\n' | nc -q1 127.0.0.1 $port
kill -SEGV $pid
wait $pid 2>/dev/null || true
for _ in $(seq 1 50); do
  coredumpctl list $pid >/dev/null 2>&1 && break
  sleep 0.2
done
coredumpctl dump $pid -o core
journalctl -o json COREDUMP_PID=$pid | python3 -c '
import json, sys
for line in sys.stdin:
    e = json.loads(line)
    v = e.get("COREDUMP_OPEN_FDS")
    if v is None:
        continue
    if isinstance(v, list):
        v = bytes(v).decode()
    open("open_fds.txt", "w").write(v)
    break
'
cat open_fds.txt
"$lz" core --systemd-fds open_fds.txt --fd 3=listen:127.0.0.1:$port
sleep 0.5
out=$(printf 'GET k\nINCR\n' | nc -q1 127.0.0.1 $port)
echo "$out"
test "$(echo "$out" | head -1)" = "from-systemd"
test "$(echo "$out" | tail -1)" = "2"
kill -9 $pid || true
