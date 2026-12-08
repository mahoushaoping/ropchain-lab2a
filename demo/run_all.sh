#!/bin/bash
# Run the Experiment 2A exploits end to end, non-interactively.
#   ./run_all.sh          the main solution of every challenge
#   ./run_all.sh full     also the alternative methods of challenges 02, 05, 06 and 07
cd "$(dirname "$0")/../exploits" || exit 1

run () {            # run <script> [method]
    echo
    echo "=================================================================="
    echo "== $1${2:+ (--method $2)}"
    echo "=================================================================="
    python3 "$1.py" --demo ${2:+--method "$2"}
}

run 01_ret2text
run 02_ret2shellcode
[ "$1" = full ] && run 02_ret2shellcode classic
run 03_ret2syscall
run 04_ret2libc1
run 05_ret2libc2
[ "$1" = full ] && run 05_ret2libc2 direct
run 06_ret2libc3
[ "$1" = full ] && run 06_ret2libc3 dynelf
run 07_ret2csu
[ "$1" = full ] && run 07_ret2csu csu && run 07_ret2csu one
echo
echo "== all done =="
