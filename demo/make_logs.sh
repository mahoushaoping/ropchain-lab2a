#!/bin/bash
# Regenerate everything under logs/.  Run inside the experiment container:
#   bash demo/make_logs.sh
cd "$(dirname "$0")/.." || exit 1
export PWNLIB_NOTERM=1 TERM=xterm
mkdir -p logs

{
    echo "== /etc/os-release"; head -2 /etc/os-release
    echo "== uname -a";        uname -a
    echo "== randomize_va_space: $(cat /proc/sys/kernel/randomize_va_space)"
    echo "== $(gcc --version | head -1)"
    echo "== $(python3 --version)  pwntools $(python3 -c 'import pwn; print(pwn.version)' 2>/dev/null)"
    echo "== $(gdb --version | head -1)"
    for f in /lib/i386-linux-gnu/libc.so.6 /lib32/libc.so.6 /lib/x86_64-linux-gnu/libc.so.6; do
        echo "== $f"; echo "   $($f 2>&1 | head -1)"; echo "   md5 $(md5sum $f | cut -d' ' -f1)"
    done
    echo "== how the targets are executed on this host (Linux VM on Apple Silicon)"
    echo "   i386 binaries : qemu-i386 user-mode emulation (/usr/bin/qemu-i386 appears in /proc/<pid>/maps)"
    echo "   x86-64 binaries: Rosetta 2 translator from Docker Desktop; gdb cannot read their registers"
    echo "   (gdb: \"Couldn't get registers: Input/output error\"), and /proc/<pid>/maps is not visible."
} > logs/env.txt

for f in challenges/0*/*; do
    [ -f "$f" ] || continue
    echo "===== $f ====="; checksec --file="$f" 2>&1 | grep -vE "Warning: _curses|Terminal features"; echo   # checksec logs to stderr
done > logs/checksec.txt

for s in exploits/0*.py; do
    n=$(basename "$s" .py)
    python3 "$s" --demo > "logs/$n.log" 2>&1
done
python3 exploits/02_ret2shellcode.py --demo --method classic > logs/02_ret2shellcode_classic.log 2>&1
python3 exploits/05_ret2libc2.py   --demo --method direct > logs/05_ret2libc2_direct.log   2>&1
python3 exploits/06_ret2libc3.py   --demo --method dynelf  > logs/06_ret2libc3_dynelf.log    2>&1
python3 exploits/07_ret2csu.py     --demo --method csu     > logs/07_ret2csu_csu.log         2>&1
python3 exploits/07_ret2csu.py     --demo --method one     > logs/07_ret2csu_one.log         2>&1

python3 analysis/offset_scan.py > logs/offset_scan.log 2>&1
python3 analysis/nx_check.py    > logs/nx_check.log    2>&1
{ echo "\$ ROPgadget --binary challenges/07_medium_ret2csu/level5"; ROPgadget --binary challenges/07_medium_ret2csu/level5 2>/dev/null; } > logs/gadgets_level5.txt
readelf -lW challenges/04_ret2libc1/ret2libc1 > logs/readelf_ret2libc1.txt 2>&1
readelf -lW challenges/07_medium_ret2csu/level5 > logs/readelf_level5.txt 2>&1
ls -l logs
