#!/bin/bash
# Script that runs inside the experiment container while the demo video is
# recorded (host side: demo/render_video.py).
#
# Lines that start with "@@CARD" are markers: the video shows the title card
# named by the marker until the next output line.  Nothing else in the output
# is changed by the video.
export PWNLIB_NOTERM=1 TERM=xterm
cd "$(dirname "$0")/.." || exit 1

card () { echo "@@CARD $1"; sleep 3.2; }          # 标题页停留 3.2 秒

checksec_of () {                     # protection lines of one binary
    checksec --file="$1" 2>&1 | grep -E "Arch|RELRO|Stack:|NX|PIE" | sed 's/^ *//'   # checksec logs to stderr
}

run () {                             # run <card> <binary> <script> [method]
    card "$1"
    echo "\$ checksec ${2#challenges/}"
    checksec_of "challenges/$2"
    echo
    sleep 1.5                            # 让 checksec 的结果停留一会
    echo "\$ python3 exploits/${3}.py --demo${4:+ --method $4}"
    python3 "exploits/${3}.py" --demo ${4:+--method "$4"}
    sleep 3.5                            # 这一段最后的画面停留 3.5 秒
}

card 00
echo "\$ uname -srmo"
uname -srmo
echo "\$ head -1 /etc/os-release"
head -1 /etc/os-release
echo "\$ python3 -c 'import pwn; print(\"pwntools\", pwn.version)'"
python3 -c 'import pwn; print("pwntools", pwn.version)' 2>/dev/null
sleep 1.2

run 01  01_ret2text/ret2text           01_ret2text
run 02  02_ret2shellcode/ret2shellcode 02_ret2shellcode
run 02b 02_ret2shellcode/ret2shellcode 02_ret2shellcode classic
run 03  03_ret2syscall/ret2syscall     03_ret2syscall
run 04  04_ret2libc1/ret2libc1         04_ret2libc1
run 05  05_ret2libc2/ret2libc2         05_ret2libc2
run 05b 05_ret2libc2/ret2libc2         05_ret2libc2 direct
run 06  06_ret2libc3/ret2libc3         06_ret2libc3
run 06b 06_ret2libc3/ret2libc3         06_ret2libc3 dynelf
run 07  07_medium_ret2csu/level5       07_ret2csu
run 07b 07_medium_ret2csu/level5       07_ret2csu csu
run 07c 07_medium_ret2csu/level5       07_ret2csu one

card 99
sleep 3
