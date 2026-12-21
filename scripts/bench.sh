#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
lz="$here/target/release/lazarus"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
gcc -O2 -g -pthread -o "$work/lzkvd" "$here/tests/servers/kvserver.c"
port=22600

wait_port() {
    for _ in $(seq 1 500); do
        if (exec 3<>/dev/tcp/127.0.0.1/$1) 2>/dev/null; then return 0; fi
        sleep 0.01
    done
    return 1
}

ms() { echo "$1" | grep -o 'in [0-9.]* ms' | grep -o '[0-9.]*'; }

median() { sort -n | awk '{a[NR]=$1} END {print a[int((NR+1)/2)]}'; }

echo "| keys | heap RSS | core size | restore (copy) | restore (--lazy) | digest equal |"
echo "|---|---|---|---|---|---|"
for keys in 0 100000 1000000 3000000; do
    "$work/lzkvd" --port $port >/dev/null 2>&1 &
    pid=$!
    wait_port $port
    printf 'FILL %s\n' $keys | timeout 300 nc -q1 127.0.0.1 $port >/dev/null
    before=$(printf 'DIGEST\n' | nc -q1 127.0.0.1 $port)
    rss=$(awk '/VmRSS/ {printf "%.0f MiB", $2/1024}' /proc/$pid/status)
    "$lz" dump $pid -o "$work/core" --kill >/dev/null
    wait $pid 2>/dev/null || true
    size=$(du -m "$work/core" | cut -f1)
    eager=(); lazy=(); same=yes
    for mode in copy lazy; do
        for _ in 1 2 3 4 5; do
            flag=""; [ $mode = lazy ] && flag="--lazy"
            out=$("$lz" "$work/core" $flag --new-pid 2>&1)
            newpid=$(echo "$out" | grep -o 'pid [0-9]* is running' | grep -o '[0-9]*')
            wait_port $port
            after=$(printf 'DIGEST\n' | nc -q1 127.0.0.1 $port)
            [ "$after" = "$before" ] || same=no
            t=$(ms "$out")
            if [ $mode = copy ]; then eager+=("$t"); else lazy+=("$t"); fi
            kill -9 $newpid
            while (exec 3<>/dev/tcp/127.0.0.1/$port) 2>/dev/null; do sleep 0.01; done
        done
    done
    e=$(printf '%s\n' "${eager[@]}" | median)
    l=$(printf '%s\n' "${lazy[@]}" | median)
    echo "| $keys | $rss | ${size} MiB | $e ms | $l ms | $same |"
    port=$((port + 1))
done
