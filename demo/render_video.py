#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Render the recorded demo session to <name>_<student-id>_ex2A_play.mp4.

The session is recorded on the host with asciinema while record_script.sh runs
inside the experiment container:

    asciinema rec --cols 110 --rows 32 --idle-time-limit 5 \\
        -c "docker exec -i exp2a_pwn bash <src>/demo/record_script.sh" demo.cast
    python3 render_video.py demo.cast demo.mp4 --cjk-font <font with CJK glyphs> \
        --credit "<name> <student-id>"

Every terminal line of the recording is shown as it was emitted.  The only
thing added by this script are the title cards: a "@@CARD <id>" marker line
switches to the card with that id until the next output line.

Needs: pillow, imageio-ffmpeg.  Fonts: a monospace font (Menlo) and a font with
Simplified Chinese glyphs (for example Hiragino Sans GB on macOS).
"""
import argparse
import json
import os
import re
import shutil
import subprocess

from PIL import Image, ImageDraw, ImageFont
import imageio_ffmpeg

COLS, ROWS = 110, 32
FPS = 10
MAX_LINES_PER_FRAME = 3          # slows down bursts so that they can be read
TAIL = 1.5                       # seconds to keep the last frame

CARDS = {
    "00": ("《软件与系统安全》实验 2A　演示视频",
           ["栈溢出与 ROP 利用",
            "6 道基础题 + CTF-wiki 中级题 ret2csu（HITCON CTF 2016 level5）",
            "环境：Ubuntu 22.04 · glibc 2.35 · pwntools（Docker 容器 exp2a_pwn）"]),
    "01": ("01　ret2text",
           ["main() 用 gets() 读入栈缓冲区；secure() 中已有 system(\"/bin/sh\") 的调用序列",
            "返回地址改为该序列的地址 0x0804863a，main 返回后直接执行 system(\"/bin/sh\")"]),
    "02": ("02　ret2shellcode（mprotect 适配方案）",
           ["输入开头的 shellcode 被 strncpy 复制到全局缓冲区 buf2",
            "puts 泄露 libc 后调用 mprotect 把 buf2 所在页设为可执行，再返回 buf2 执行 shellcode"]),
    "02b": ("02　ret2shellcode（课堂原方案）",
            ["直接把返回地址改为 buf2",
            "新内核上 buf2 所在数据段不可执行，进程以 SIGSEGV 结束，这是预期结果"]),
    "03": ("03　ret2syscall",
           ["静态链接程序，没有 system()，但有 \"/bin/sh\"",
            "用 pop eax / ebx / ecx / edx 填好 execve(\"/bin/sh\", 0, 0) 的寄存器，int 0x80 触发系统调用"]),
    "04": ("04　ret2libc1",
           ["返回地址改为 system@plt",
            "按 cdecl 约定在其后依次放返回地址占位和 \"/bin/sh\" 的地址"]),
    "05": ("05　ret2libc2（方案一：pop 清理参数）",
           ["程序里没有 \"/bin/sh\"：先 gets(buf2) 把它写进去",
            "用 pop ebx ; ret 弹掉 gets 的参数，再调用 system(buf2)"]),
    "05b": ("05　ret2libc2（方案二：省掉 pop）",
            ["gets 的返回地址直接填 system@plt",
            "buf2 出现两次：一次是 gets 的参数，一次是 system 的参数"]),
    "06": ("06　ret2libc3（方法一：已知 libc 文件）",
           ["程序里既没有 system 也没有 \"/bin/sh\"",
            "puts 泄露 __libc_start_main 的 GOT 项，回到 _start 再次溢出，调用 libc 中的 system(\"/bin/sh\")"]),
    "06b": ("06　ret2libc3（方法二：DynELF，不需要 libc 文件）",
            ["通过 80 次泄露读取目标进程的动态链接结构，按名字解析出 system",
            "\"/bin/sh\" 由 gets 写入 .bss"]),
    "07": ("中级题 ret2csu：HITCON 2016 level5（方法一）",
           ["程序没有能设置 rdx 的 gadget，用 __libc_csu_init 的两段 gadget 调用 write(1, write@got, 8) 泄露 libc",
            "第二阶段用程序自身的 pop rdi ; ret（0x400623）调用 system(\"/bin/sh\")"]),
    "07b": ("level5（方法二：纯 ret2csu）",
            ["一次 csu 调用 read，把 \"/bin/sh\" 和 system 的地址写入可写页",
            "再一次 csu 调用 system；不使用 libc 中的任何 gadget"]),
    "07c": ("level5（方法三：one_gadget）",
            ["直接返回到 libc 中的 execve(\"/bin/sh\", rbp-0x50, r12)",
            "把 saved rbp 指向全 0 的可写页，满足它的约束"]),
    "99": ("7 道题全部取得 shell",
           ["11 次成功利用；课堂原方案（仅旧内核可用）1 次预期内的失败"]),
}

ANSI = re.compile(r"\x1b\[[0-9;?]*[a-zA-Z]|\x1b\][^\x07]*\x07")
BG, FG, DIM = "#1e1e1e", "#d4d4d4", "#7f848e"
GREEN, YELLOW, RED, CYAN, ACCENT = "#98c379", "#e5c07b", "#e06c75", "#56b6c2", "#61afef"


def colour(line):
    if line.startswith("$ ") or line.startswith("sh$ "):
        return GREEN
    if line.startswith("[+]") or line.startswith("uid="):
        return GREEN
    if line.startswith("[-]"):
        return RED
    if line.startswith("[*]"):
        return YELLOW
    if line.startswith("Arch") or line.startswith("RELRO") or line.startswith("Stack") \
            or line.startswith("NX") or line.startswith("PIE"):
        return CYAN
    return FG


def wrap(draw, text, font, width):
    words, lines, cur = text.split(" "), [], ""
    for w in words:
        trial = (cur + " " + w).strip()
        if draw.textlength(trial, font=font) <= width:
            cur = trial
        else:
            lines.append(cur)
            cur = w
    lines.append(cur)
    return lines


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cast")
    ap.add_argument("out")
    ap.add_argument("--cjk-font", required=True)
    ap.add_argument("--mono-font", default="/System/Library/Fonts/Menlo.ttc")
    ap.add_argument("--workdir", default="/tmp/exp2a_video_frames")
    ap.add_argument("--credit", default="",
                    help="name and student id for the footer and the last card (leave empty for none)")
    a = ap.parse_args()

    events = []
    with open(a.cast, encoding="utf-8") as f:
        for raw in f:
            raw = raw.strip()
            if raw.startswith("{"):
                continue
            t, kind, data = json.loads(raw)
            if kind == "o":
                events.append((t, data))
    duration = events[-1][0] if events else 0

    mono = ImageFont.truetype(a.mono_font, 15)
    cjk_title = ImageFont.truetype(a.cjk_font, 38)
    cjk_body = ImageFont.truetype(a.cjk_font, 22)
    cjk_small = ImageFont.truetype(a.cjk_font, 17)
    ch_w, line_h = mono.getlength("M"), 19
    W, H = int(COLS * ch_w) + 36, ROWS * line_h + 50 + 18
    H += H % 2
    W += W % 2

    if os.path.isdir(a.workdir):
        shutil.rmtree(a.workdir)
    os.makedirs(a.workdir)

    lines, cur, card, card_active = [], "", None, False
    pending = ""
    idx = 0
    total = int((duration + TAIL) * FPS)
    for frame in range(total):
        t = frame / FPS
        while idx < len(events) and events[idx][0] <= t:
            pending += events[idx][1]
            idx += 1
        # release at most MAX_LINES_PER_FRAME complete lines per frame
        cut, seen = len(pending), 0
        for m in re.finditer(r"\r?\n", pending):
            seen += 1
            if seen > MAX_LINES_PER_FRAME:
                cut = m.start()
                break
        chunk, pending = pending[:cut], pending[cut:]
        for part in re.split(r"(\r?\n)", chunk):
            if re.fullmatch(r"\r?\n", part):
                if cur.startswith("@@CARD "):
                    card, card_active = cur[7:].strip(), True
                else:
                    lines.append(cur)
                    card_active = False
                cur = ""
            elif part:
                cur += ANSI.sub("", part)
                card_active = False

        if card_active:
            title, body = CARDS.get(card, ("", []))
            if card == "99" and a.credit:
                body = body + [a.credit]
            foot = (a.credit + "　") if a.credit else ""
            img = Image.new("RGB", (W, H), BG)
            d = ImageDraw.Draw(img)
            d.rectangle([70, 150, 76, 150 + 14 + 44 * len(body) + 46], fill=ACCENT)
            d = ImageDraw.Draw(img)
            for size in (38, 33, 28, 24):                # shrink long titles
                title_font = ImageFont.truetype(a.cjk_font, size)
                if d.textlength(title, font=title_font) <= W - 180:
                    break
            d.text((104, 150 - size / 2), title, font=title_font, fill="#ffffff")
            y = 214
            for para in body:
                for ln in wrap(d, para, cjk_body, W - 170):
                    d.text((104, y), ln, font=cjk_body, fill="#c8ccd0")
                    y += 36
                y += 10
            d.text((W - 40, H - 34), foot + "实验 2A", font=cjk_small, fill=DIM, anchor="rs")
        else:
            img = Image.new("RGB", (W, H), BG)
            d = ImageDraw.Draw(img)
            d.rectangle([0, 0, W, 32], fill="#2d2d2d")
            for i, c in enumerate(("#ff5f56", "#ffbd2e", "#27c93f")):
                d.ellipse([14 + i * 20, 10, 24 + i * 20, 20], fill=c)
            d.text((W / 2, 16), "exp2a_pwn — 实验 2A demo", font=cjk_small, fill="#bbbbbb", anchor="mm")
            y = 50
            shown = lines[-ROWS:] if not cur else lines[-(ROWS - 1):]
            for line in shown:
                d.text((18, y), line[:COLS], font=mono, fill=colour(line))
                y += line_h
            if cur:
                d.text((18, y), cur[:COLS], font=mono, fill=colour(cur))
            if int(t * 2) % 2 == 0:                    # blinking cursor
                x = 18 + mono.getlength(cur[:COLS])
                d.rectangle([x + 1, y + 2, x + ch_w - 1, y + line_h - 4], fill="#aaaaaa")
        img.save(os.path.join(a.workdir, "f_%05d.png" % frame))

    subprocess.check_call([imageio_ffmpeg.get_ffmpeg_exe(), "-y", "-framerate", str(FPS),
                           "-i", os.path.join(a.workdir, "f_%05d.png"), "-c:v", "libx264",
                           "-pix_fmt", "yuv420p", "-crf", "20", "-movflags", "+faststart", a.out],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    shutil.rmtree(a.workdir)
    print("wrote %s: %d frames, %dx%d, %.1f s" % (a.out, total, W, H, total / FPS))


if __name__ == "__main__":
    main()
