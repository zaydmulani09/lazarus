#!/bin/bash
set -u
root=$(cd "$(dirname "$0")/.." && pwd)
lz="$root/target/release/lazarus"
work=$(mktemp -d)
port=22499
echo "== kernel and tools"
uname -a
gdb --version | head -1
gcc --version | head -1
ldd --version | head -1
echo "== build test server"
gcc -O2 -g -pthread -Wall -o "$work/lzkvd" "$root/tests/servers/kvserver.c"
cd "$work"
./lzkvd --port $port --threads 2 >/dev/null 2>&1 &
pid=$!
for i in $(seq 50); do
  nc -z 127.0.0.1 $port && break
  sleep 0.1
done
echo "== /proc/$pid/maps"
cat /proc/$pid/maps
echo "== VmFlags per mapping"
awk '/^[0-9a-f]+-[0-9a-f]+ /{m=$1" "$6} /^VmFlags/{print m": "$0}' /proc/$pid/smaps
echo "== coredump_filter"
cat /proc/$pid/coredump_filter
echo "== glibc tunables"
/lib64/ld-linux-x86-64.so.2 --list-tunables | grep -i -E "guard|stack"
echo "== gcore stderr"
gcore -o "$work/core" $pid 2>&1 >/dev/null | head -20
"$lz" dump $pid -o "$work/lzcore"
echo "== core program headers"
readelf -lW "$work/core.$pid" | sed -n '/Program Headers/,/Section to Segment/p'
echo "== core notes"
readelf -nW "$work/core.$pid" | grep -v '^ *0x' | head -60
readelf -nW "$work/core.$pid" | sed -n '/NT_FILE/,/^$/p' | head -60
echo "== lazarus inspect"
"$lz" inspect "$work/core.$pid"
kill -9 $pid
wait $pid 2>/dev/null
sleep 0.3
echo "== lazarus restore"
dmesg -C 2>/dev/null
"$lz" "$work/core.$pid" --fd "3=listen:127.0.0.1:$port" --fd 4=epoll:3
sleep 1
if kill -0 $pid 2>/dev/null; then
  echo "restored pid $pid alive"
  grep -E "State|Threads" /proc/$pid/status
  cat /proc/$pid/maps
  printf 'GET name\nPID\n' | timeout 2 nc -q1 127.0.0.1 $port
else
  echo "restored pid $pid is gone"
fi
echo "== dmesg"
dmesg | tail -20
kill -9 $pid 2>/dev/null
wait $pid 2>/dev/null
sleep 0.3
echo "== restore from lazarus dump"
"$lz" "$work/lzcore" --fd "3=listen:127.0.0.1:$port" --fd 4=epoll:3
sleep 1
grep -E "State|Threads" /proc/$pid/status 2>/dev/null || echo "restored pid $pid is gone"
printf 'GET name\nPID\n' | timeout 2 nc -q1 127.0.0.1 $port
kill -9 $pid 2>/dev/null
rm -rf "$work"
true
