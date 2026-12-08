# 实验 2A：基于栈溢出的 ROP 利用

《软件与系统安全》实验 2A（基于栈溢出的 ROP 利用）的源码。

仓库：https://github.com/mahoushaoping/ropchain-lab2a（MIT 许可证）

## 目录

| 目录 | 内容 |
|---|---|
| `exploits/` | 7 个 pwntools exploit。`common.py` 是它们的公共代码 |
| `analysis/` | 两个验证脚本：返回地址偏移扫描、buf2 所在页是否可执行 |
| `challenges/` | 题目二进制：CTF-wiki 的 6 道基础题与中级题 level5 |
| `libs/` | 目标实际加载的 libc（i386、amd64），用于查符号偏移 |
| `logs/` | 各脚本的实际输出，以及 checksec、ROPgadget、one_gadget、readelf 的结果 |
| `demo/` | 一键运行、日志生成、演示视频的录制与渲染脚本 |
| `report/` | 实验报告的 Markdown 源文件和 PDF 构建脚本。仅在提交包中提供，不在本仓库中 |

## 运行

环境：Ubuntu 22.04、glibc 2.35、pwntools 4.15.1（`pip install -r requirements.txt`）。

```bash
cd exploits
python3 01_ret2text.py --demo            # 非交互：自动执行 id、whoami、pwd 后退出
python3 07_ret2csu.py --method csu       # 不加 --demo 得到可交互的 shell
cd .. && bash demo/run_all.sh full       # 运行全部题目与备选方法
```

有备选方法的脚本：

| 脚本 | `--method` 的取值（第一个为默认） |
|---|---|
| `02_ret2shellcode.py` | `mprotect`、`classic` |
| `05_ret2libc2.py` | `pop`、`direct` |
| `06_ret2libc3.py` | `libc`、`dynelf` |
| `07_ret2csu.py` | `pop-rdi`、`csu`、`one` |

每种方法的分析与对比见实验报告。
