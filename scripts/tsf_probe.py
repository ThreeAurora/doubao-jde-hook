# -*- coding: utf-8 -*-
"""TSF 全局 compartment 探针 v2
================================================================
目的：验证外挂能否跨进程读到「当前输入法（豆包）的中/英文态」，
      从而用 IME 状态替代反引号触发键。

流程：
  1 CoInitializeEx
  2 拿 ITfThreadMgr（msctf.TF_CreateThreadMgr 优先）
  3 Activate
  4 GetGlobalCompartment (ITfThreadMgr vtable[13])
  5 EnumCompartments 全量枚举（看全局层到底有什么键）
  6 对 KEYBOARD_OPENCLOSE / INPUTMODE_CONVERSION 等读数，轮询看 Shift 是否改变

用法: python tsf_probe.py [轮询秒数, 默认 14]
"""
import ctypes
import sys
import time
from ctypes import (POINTER, Structure, byref, c_ubyte, c_ulong, c_ushort,
                    c_void_p)

if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')

ole32 = ctypes.WinDLL('ole32')
user32 = ctypes.WinDLL('user32')
C_LONG = ctypes.c_long


# ---------------- GUID ----------------
class GUID(Structure):
    _fields_ = [('d1', c_ulong), ('d2', c_ushort), ('d3', c_ushort), ('d4', c_ubyte * 8)]

    def __str__(self):
        b = bytes(self.d4)
        return '%08X-%04X-%04X-%s-%s' % (self.d1, self.d2, self.d3,
                                         b[:2].hex().upper(), b[2:].hex().upper())


def mk(s):
    p = s.strip('{}').split('-')
    return GUID(int(p[0], 16), int(p[1], 16), int(p[2], 16),
                (c_ubyte * 8)(*bytes.fromhex(p[3] + p[4])))


IID_TFMGR = mk('AA80E7EE-2021-11D2-93E0-0060B067B86E')     # IID_ITfThreadMgr
IID_CMGR = mk('7DCAB57E-37C9-4D37-9FE6-B4B48A8FF9CC')      # IID_ITfCompartmentMgr
IID_COMP = mk('7175664A-4E1C-4CA6-8A8C-4A0A8B0E1C1A')      # IID_ITfCompartment

WELL_KNOWN = {
    '71AA0FA0-8DBD-11D2-95A9-80B78C800000': 'KEYBOARD_OPENCLOSE(中/英开闭)',
    '71AA0FA1-8DBD-11D2-95A9-80B78C800000': 'KEYBOARD_INPUTMODE',
    '71AA0FA2-8DBD-11D2-95A9-80B78C800000': 'INPUTMODE_CONVERSION(转换模式)',
    '71AA0FA3-8DBD-11D2-95A9-80B78C800000': 'INPUTMODE_SENTENCE',
    '71AA0FA4-8DBD-11D2-95A9-80B78C800000': 'INPUTMODE_AUTOMATIC',
    '71AA0FA5-8DBD-11D2-95A9-80B78C800000': 'KEYBOARD_DISABLED',
    '71AA0FA6-8DBD-11D2-95A9-80B78C800000': 'INPUTMODE_PHRASEPREDICT',
    '71AA0FA7-8DBD-11D2-95A9-80B78C800000': 'INPUTSCOPE_ALWAYS',
    '17A1E0E9-1D2F-4AB5-B1A4-A9E0B4E9C5F6': '?',
}
GUID_OPEN = mk('71AA0FA0-8DBD-11D2-95A9-80B78C800000')
GUID_CONV = mk('71AA0FA2-8DBD-11D2-95A9-80B78C800000')

HRESULT_OK = 0


def hx(r):
    return '%08X' % (r & 0xFFFFFFFF)


def vtbl(obj_ptr):
    return ctypes.cast(ctypes.cast(obj_ptr, POINTER(c_void_p))[0], POINTER(c_void_p))


def call(obj_ptr, idx, proto, *args):
    fp = ctypes.cast(vtbl(obj_ptr)[idx], proto)
    return fp(obj_ptr, *args)


class VARIANT(Structure):
    _fields_ = [('vt', c_ushort), ('_pad', c_ubyte * 6), ('_data', c_ubyte * 8)]


def var_desc(v):
    raw = bytes(v._data)
    if v.vt == 0:
        return 'EMPTY'
    if v.vt == 3:
        return 'INT=%d' % ctypes.c_int32.from_buffer_copy(raw[:4]).value
    if v.vt == 11:
        return 'BOOL=%d' % ctypes.c_int16.from_buffer_copy(raw[:2]).value
    if v.vt == 2:
        return 'I2=%d' % ctypes.c_int16.from_buffer_copy(raw[:2]).value
    return 'vt=%d raw=%s' % (v.vt, raw.hex())


def get_tfmgr():
    tm = c_void_p()
    try:
        msctf = ctypes.WinDLL('msctf')
        msctf.TF_CreateThreadMgr.restype = C_LONG
        msctf.TF_CreateThreadMgr.argtypes = [POINTER(c_void_p)]
        hr = msctf.TF_CreateThreadMgr(byref(tm))
        print('[2] TF_CreateThreadMgr -> %s ptr=%s' % (hx(hr), hex(tm.value or 0)))
    except Exception as e:
        print('[2] TF_CreateThreadMgr 不可用: %r' % e)
    if not tm.value:
        CLSID = mk('529A00DA-756E-11D2-B0A2-0080C87F5B77')
        ole32.CoCreateInstance.restype = C_LONG
        ole32.CoCreateInstance.argtypes = [POINTER(GUID), c_void_p, c_ulong,
                                           POINTER(GUID), POINTER(c_void_p)]
        hr = ole32.CoCreateInstance(byref(CLSID), None, 1, byref(IID_TFMGR), byref(tm))
        print('[2] CoCreateInstance(TF_ThreadMgr) -> %s ptr=%s' % (hx(hr), hex(tm.value or 0)))
    return tm


def main():
    secs = float(sys.argv[1]) if len(sys.argv) > 1 else 14.0

    hr = ole32.CoInitializeEx(None, 2)
    print('[1] CoInitializeEx -> %s' % hx(hr))

    tm = get_tfmgr()
    if not tm.value:
        print('    拿不到 ITfThreadMgr，退出')
        return 1

    # Activate (ITfThreadMgr vtable[3])
    ACT = ctypes.WINFUNCTYPE(C_LONG, c_void_p, POINTER(c_ulong))
    tid = c_ulong()
    print('[3] Activate -> %s clientId=%d' % (hx(call(tm, 3, ACT, byref(tid))), tid.value))

    # GetGlobalCompartment (vtable[13])
    GETGC = ctypes.WINFUNCTYPE(C_LONG, c_void_p, POINTER(c_void_p))
    cmgr = c_void_p()
    hr = call(tm, 13, GETGC, byref(cmgr))
    print('[4] GetGlobalCompartment -> %s ptr=%s' % (hx(hr), hex(cmgr.value or 0)))
    if not cmgr.value:
        return 1

    GETV = ctypes.WINFUNCTYPE(C_LONG, c_void_p, POINTER(VARIANT))

    def read(comp_ptr):
        v = VARIANT()
        hr = call(comp_ptr, 4, GETV, byref(v))   # [4]=GetValue ([3]=SetValue)
        return ('ERR:%s' % hx(hr)) if hr != HRESULT_OK else var_desc(v)

    # ---- EnumCompartments (ITfCompartmentMgr vtable[4]) ----
    ENUM = ctypes.WINFUNCTYPE(C_LONG, c_void_p, POINTER(c_void_p))
    en = c_void_p()
    hr = call(cmgr, 4, ENUM, byref(en))
    print('[5] EnumCompartments -> %s ptr=%s' % (hx(hr), hex(en.value or 0)))
    found = []
    if en.value and hr == HRESULT_OK:
        NEXT = ctypes.WINFUNCTYPE(C_LONG, c_void_p, c_ulong, POINTER(GUID), POINTER(c_ulong))
        GETC = ctypes.WINFUNCTYPE(C_LONG, c_void_p, POINTER(GUID), POINTER(c_void_p))
        buf = (GUID * 8)()
        fetched = c_ulong()
        while True:
            hr = call(en, 3, NEXT, 8, buf, byref(fetched))
            if hr != 0 or fetched.value == 0:
                break
            for i in range(fetched.value):
                s = str(buf[i])
                p = c_void_p()
                if call(cmgr, 3, GETC, byref(buf[i]), byref(p)) == 0 and p.value:
                    found.append((s, p))
                    print('     {%s} %-34s = %s' % (s, WELL_KNOWN.get(s, '?'), read(p)))
    print('[5] 全局 compartment 共 %d 项' % len(found))

    # ---- 关注键（可能在枚举里没有，也单独取一次）----
    watched = {}
    GETC = ctypes.WINFUNCTYPE(C_LONG, c_void_p, POINTER(GUID), POINTER(c_void_p))
    for name, key in (('OPENCLOSE', GUID_OPEN), ('CONVERSION', GUID_CONV)):
        p = c_void_p()
        call(cmgr, 3, GETC, byref(key), byref(p))
        if p.value:
            watched[name] = p
            print('[6] %s(单独取) = %s' % (name, read(p)))

    if not watched:
        print('[6] 关注键取不到')
        return 1

    print('-' * 74)
    print('轮询 %.0f 秒（6 秒时自动模拟单击 Shift 切中英文）……' % secs)
    last = None
    t0 = time.time()
    toggled = False
    while time.time() - t0 < secs:
        cur = tuple(read(p) for p in watched.values())
        if cur != last:
            print(' [%5.2fs] %s' % (time.time() - t0,
                                    '  '.join('%s=%s' % (n, v) for n, v in zip(watched, cur))))
            last = cur
        if not toggled and time.time() - t0 > 6:
            toggled = True
            user32.keybd_event(0x10, 0x2A, 0, 0)
            user32.keybd_event(0x10, 0x2A, 2, 0)
            print(' >>> 已模拟单击 Shift')
        time.sleep(0.12)
    print('-' * 74)
    print('判读：Shift 前后有变化 => 外挂可读豆包状态；恒定 ERR/EMPTY => 全局层拿不到')
    return 0


if __name__ == '__main__':
    sys.exit(main())
