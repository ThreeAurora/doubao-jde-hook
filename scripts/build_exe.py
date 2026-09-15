# -*- coding: utf-8 -*-
"""一键把简单鹤外挂打包成免依赖单文件 exe（用户机器不用装 Python）。

用法:
    python scripts/build_exe.py

做的事:
    1. 把 外挂/jd_helper_v7.pyw 复制成构建树里的 jd_helper_entry.py
    2. 用 PyInstaller --onefile --noconsole 打包
    3. 把产物拷到 release/v7-外挂-透传版/jd_helper.exe
    4. 打印大小与 md5（方便与源码版对账）

注意:
    · 源码里 _find_dict() 已按 sys.frozen 分流，并按「程序旁边 > exe 内嵌 > 安装目录」
      三级查找。所以**单发一个 exe 给对方也能用**（词表内嵌在里面了）；
      对方想换词表，就把自己的 简单鹤*.txt 放到 exe 旁边，优先级更高。
    · 改完 外挂/jd_helper_v7.pyw 记得重跑本脚本，否则 exe 还是旧的。
"""
import hashlib
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SRC_PYW = os.path.join(ROOT, '外挂', 'jd_helper_v7.pyw')
REL_DIR = os.path.join(ROOT, 'release', 'v7-外挂-透传版')
BUILD = r'E:\CCSpace\cache\tmp\jd_exe_build'
# 用哪个 Python 来打包（需要该环境里已装 PyInstaller）
BUILD_PY = r'E:\miniconda3\python.exe'
EXE_NAME = '豆包简单鹤'       # exe 文件名（用户双击看到的名字）
ICON_PATH = os.path.join(ROOT, '外挂', 'icon.ico')   # exe 文件图标 + 托盘图标


def md5(path):
    h = hashlib.md5()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def find_dict():
    """找一份用来内嵌的词表：优先项目里的，其次安装目录。"""
    for d in (os.path.join(ROOT, '外挂'), REL_DIR,
              r'C:\Program Files\DoubaoIME\简单鹤词库'):
        try:
            for fn in sorted(os.listdir(d)):
                if fn.lower().endswith('.txt') and '简单鹤' in fn:
                    return os.path.join(d, fn)
        except OSError:
            pass
    return None


def main():
    if not os.path.exists(SRC_PYW):
        print('[X] 找不到源码:', SRC_PYW)
        return 1
    if not os.path.exists(BUILD_PY):
        print('[X] 找不到打包用的 Python:', BUILD_PY)
        return 1

    entry_dir = BUILD
    os.makedirs(entry_dir, exist_ok=True)
    entry = os.path.join(entry_dir, 'jd_helper_entry.py')
    shutil.copyfile(SRC_PYW, entry)
    print('[1/4] 入口源码 ->', entry)

    # ★ 把词表也塞进 exe：这样单发一个 exe 给对方也能用（程序旁边有 txt 时仍以旁边的为准）
    dict_path = find_dict()
    if dict_path:
        print('      内嵌词表 ->', dict_path)
    else:
        print('      [!] 没找到可内嵌的词表：exe 将只能靠外部 txt')

    # 注意：这里刻意不加 --clean。--clean 会去批量清 PyInstaller 的全局 bincache，
    # 在受管环境里会撞上"批量删除确认"而中断打包。要重建就删掉 BUILD 目录即可。
    cmd = [BUILD_PY, '-m', 'PyInstaller', '--onefile', '--noconsole',
           '--noconfirm', '--name', EXE_NAME,
           '--distpath', os.path.join(BUILD, 'dist'),
           '--workpath', os.path.join(BUILD, 'work'),
           '--specpath', os.path.join(BUILD, 'spec')]
    if dict_path:
        cmd += ['--add-data', dict_path + os.pathsep + '.']
    # 托盘图标：打包内嵌，运行时从 _MEIPASS 取出加载到系统托盘；
    # 同时用 --icon 把它做成 exe 文件本身的图标（资源管理器里看得见）
    if os.path.exists(ICON_PATH):
        print('      内嵌图标 ->', ICON_PATH)
        cmd += ['--add-data', ICON_PATH + os.pathsep + '.']
        cmd += ['--icon', ICON_PATH]          # exe 文件图标
    else:
        print('      [!] 没找到托盘图标 icon.ico：exe 将无托盘图标')
    cmd.append(entry)
    print('[2/4] 打包中 ...')
    r = subprocess.run(cmd, cwd=entry_dir)
    if r.returncode != 0:
        print('[X] PyInstaller 失败，返回码', r.returncode)
        return 1

    built = os.path.join(BUILD, 'dist', EXE_NAME + '.exe')
    if not os.path.exists(built):
        print('[X] 没找到产物:', built)
        return 1

    os.makedirs(REL_DIR, exist_ok=True)
    dst = os.path.join(REL_DIR, EXE_NAME + '.exe')
    shutil.copyfile(built, dst)
    print('[3/4] 产物 ->', dst)

    print('[4/4] 校验')
    print('      源码 md5 :', md5(SRC_PYW))
    print('      exe  md5 :', md5(dst))
    print('      exe 大小 : %.1f MB' % (os.path.getsize(dst) / 1048576.0))
    return 0


if __name__ == '__main__':
    sys.exit(main())
