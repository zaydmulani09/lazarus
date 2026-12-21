#!/usr/bin/env bash
here=$(cd "$(dirname "$0")/.." && pwd)
export PATH="$here/target/release:$PATH"
work=/tmp/lazarus-demo
rm -rf "$work" && mkdir -p "$work" && cd "$work"
gcc -O2 -g -pthread -o kvd "$here/tests/servers/kvserver.c"
ulimit -c unlimited
export PS1='$ '

say() { printf '\033[1;33m# %s\033[0m\n' "$*"; sleep 0.8; }
run() {
    printf '\033[1;32m$\033[0m '
    local s="$*"
    for ((i = 0; i < ${#s}; i++)); do printf '%s' "${s:i:1}"; sleep 0.02; done
    printf '\n'
    eval "$s"
    sleep "${PAUSE:-0.9}"
}

clear
say "a redis with some state in it"
run 'redis-server --port 22700 --save "" --appendonly no --logfile redis.log & PID=$!; sleep 0.5'
run 'redis-cli -p 22700 SET greeting "hello from the dead"'
run 'redis-cli -p 22700 INCRBY visits 41'
run 'seq 1 100000 | sed "s/.*/SET key:& value-&/" | redis-cli -p 22700 --pipe | tail -1'
say "record its sockets and signal handlers (cores do not contain them)"
run 'lazarus capture $PID; sleep 1'
say "now it dies"
run 'kill -SEGV $PID; sleep 1'
run 'redis-cli -p 22700 GET greeting'
run 'ls -lh core'
say "bring it back from the core file"
PAUSE=1.5 run 'lazarus core'
run 'redis-cli -p 22700 GET greeting'
run 'redis-cli -p 22700 INCR visits'
run 'redis-cli -p 22700 DBSIZE'
run 'ps -o pid,stat,args -p $PID'
kill -9 $PID 2>/dev/null
sleep 0.3
clear
say "a C server that segfaults on a NULL pointer, under live traffic"
run 'lazarus install -d /tmp/lazarus-demo/crashes -m kvd -r -k'
run './kvd --port 22701 2>/dev/null & sleep 0.3'
run 'printf "SET color green\n" | nc -q1 127.0.0.1 22701'
run 'incr() { exec 3<>/dev/tcp/127.0.0.1/22701 && echo INCR >&3 && read -r n <&3 && printf "%s " "$n" || printf "REFUSED "; exec 3>&-; } 2>/dev/null'
PAUSE=1.5 run 'for i in $(seq 1 40); do [ $i = 15 ] && echo CRASH >/dev/tcp/127.0.0.1/22701 && printf "\033[31m<segfault> \033[0m"; incr; sleep 0.05; done; echo'
run 'printf "GET color\n" | nc -q1 127.0.0.1 22701'
run 'cat crashes/lazarus.log'
run 'lazarus uninstall -d /tmp/lazarus-demo/crashes'
pkill -9 -x kvd 2>/dev/null
sleep 1
