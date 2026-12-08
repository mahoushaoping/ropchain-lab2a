#!/bin/bash
# Run all Experiment 2A exploits in demo mode (non-interactive).
# Each exploit prints "PWNED" and the id of the spawned shell.
cd "$(dirname "$0")/../exploits" || exit 1

BANNER='\033[1;36m'
GREEN='\033[1;32m'
RESET='\033[0m'

run_one () {
    local name="$1"
    local desc="$2"
    echo
    printf "${BANNER}============================================================${RESET}\n"
    printf "${BANNER}  %s  --  %s${RESET}\n" "$name" "$desc"
    printf "${BANNER}============================================================${RESET}\n"
    python3 "$name.py" --demo
}

run_one 01_ret2text        "ret2text: jump into system('/bin/sh') sequence"
run_one 02_ret2shellcode   "ret2shellcode: shellcode in buf2 (mprotect-assisted)"
run_one 03_ret2syscall     "ret2syscall: execve via pop gadgets + int 0x80"
run_one 04_ret2libc1       "ret2libc1: system@plt + '/bin/sh' in .rodata"
run_one 05_ret2libc2       "ret2libc2: gets('/bin/sh') into buf2, then system"
run_one 06_ret2libc3       "ret2libc3: leak __libc_start_main, then system"
run_one 07_ret2csu         "ret2csu (medium): level5, leak write, then system"

echo
printf "${GREEN}All 7 exploits finished.${RESET}\n"
