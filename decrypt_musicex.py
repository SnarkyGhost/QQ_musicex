#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""QQ 音乐 musicex 加密音频（.mflac/.mgg/.mmp4）本地解密工具

为什么需要它：
  QQ 音乐新版客户端下载的文件是 musicex 格式。音频本体仍是 QMC2 加密
  （密钥 <= 300 字节用 Map-XOR，> 300 字节用分段 RC4），但 ekey 不再写在
  文件里，只保留 192 字节尾部元数据（歌曲 ID、media_mid、原始文件名），
  ekey 由服务端按登录账号下发。所以必须先从本机登录态拿到 ekey，再离线解密。

ekey 获取顺序：
  1. ekey_cache.json 中未过期的缓存
  2. 从运行中的 QQMusic.exe 进程内存读取登录态（uin / authst），
     调用官方 music.vkey.GetEVkey 接口
  3. 若接口未返回 ekey（例如 result=104003，账号权限/曲目受限），
     用 Frida 挂 QQMusicCommon.dll!SetEkey，并让 QQMusic.exe 打开该文件，
     截获客户端自己取到的 ekey（需要 pip install frida，QQ 音乐已登录）

ekey 全自动获取，无需手动处理：缓存 → 官方接口 → 客户端捕获，任一步失败
都会自动尝试下一步，中间过程不需要用户干预。

用法（-i 与位置参数规则相同，可传多个；也支持把文件/文件夹拖到 decrypt_musicex.cmd 上）：
  py decrypt_musicex.py                         # 处理脚本所在目录
  py decrypt_musicex.py <文件>                   # 只处理这一个文件
  py decrypt_musicex.py <目录>                   # 处理目录内所有可处理文件
  py decrypt_musicex.py -i <文件> [-o <输出文件.flac>]
  py decrypt_musicex.py -i <目录> -o <输出目录>
  py decrypt_musicex.py -i "*"                  # 处理脚本所在文件夹下所有文件
  py decrypt_musicex.py -i "目录\*"              # 等同于 -i "目录"
  py decrypt_musicex.py <文件或目录...> [-o <输出目录>]

提示：在 cmd 中手动输入路径时，若路径含空格、& 等特殊字符，请用英文双引号包住整个路径；
      直接把文件/文件夹拖到 decrypt_musicex.cmd 上由资源管理器自动加引号，不受影响。

输出：与源文件同名，扩展名按解密结果改为 .flac / .ogg / .m4a / .mp3；
      目标文件已存在时跳过。

算法与接口参数来源：GitHub 项目 jur10n/qqmusic-to-mp3 的 qqdec.py、qmc2.py
（QMC2 算法、musicex 尾部解析、GetEVkey 请求格式）；SetEkey 捕获思路参考
GitHub 项目 Violet-Evergarden1041/music-unlock。仅用于个人已购买内容的
本地格式转换。
"""

import argparse
import base64
import ctypes
import glob
import json
import os
import re
import struct
import subprocess
import sys
import threading
import time
import urllib.request

try:
    from ctypes import wintypes as wt
except ImportError:  # 非 Windows 环境无法读取进程内存/捕获 ekey
    wt = None

FOOTER_MIN = 192
MAGIC = b"musicex\x00"
AUDIO_EXTS = (".mflac", ".mgg", ".mmp4")
SOURCE_GUESS_EXT = {".mflac": ".flac", ".mgg": ".ogg", ".mmp4": ".m4a"}
EXT_MAP = {"flac": ".flac", "ogg": ".ogg", "m4a": ".m4a", "mp3": ".mp3"}
API_URL = "https://u.y.qq.com/cgi-bin/musicu.fcg"
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) QQMusic/22"
CACHE_TTL = 20 * 3600
CHUNK = 256 * 1024
EKEY_SYMBOL = "?SetEkey@EncAndDesMediaFile@@QAE_NPBDH@Z"


# ---------------------------------------------------------------------------
# musicex 尾部解析
# ---------------------------------------------------------------------------

def parse_musicex_footer(path):
    size = os.path.getsize(path)
    if size < 16:
        raise ValueError("文件太小，不是有效的 musicex 文件")
    with open(path, "rb") as f:
        f.seek(size - 16)
        trailer = f.read(16)
    if len(trailer) < 16 or trailer[8:16] != MAGIC:
        raise ValueError("不是 musicex 格式（尾部缺少 musicex 标识）")
    footer_len = struct.unpack("<I", trailer[0:4])[0]
    version = struct.unpack("<I", trailer[4:8])[0]
    if footer_len < FOOTER_MIN or footer_len >= size:
        raise ValueError("footer 长度异常: %d" % footer_len)
    with open(path, "rb") as f:
        f.seek(size - footer_len)
        footer = f.read(footer_len)
    if len(footer) != footer_len:
        raise ValueError("musicex 尾部不完整，文件可能已损坏")

    def u16str(off, n):
        raw = footer[off:off + n]
        return raw.decode("utf-16-le", "ignore").split("\x00")[0].strip()

    mid = u16str(0x0C, 60)
    filename = u16str(0x48, 68)
    if not mid or not filename:
        raise ValueError("musicex 尾部缺少 mid 或原始文件名")
    return {
        "path": path,
        "file_size": size,
        "footer_len": footer_len,
        "version": version,
        "song_id": struct.unpack("<I", footer[0:4])[0],
        "mid": mid,
        "filename": filename,
        "audio_len": size - footer_len,
    }


# ---------------------------------------------------------------------------
# Windows 进程内存读取登录态（仅本机使用，不落盘）
# ---------------------------------------------------------------------------

k32 = ctypes.WinDLL("kernel32", use_last_error=True) if wt is not None else None

if wt is not None:
    if ctypes.sizeof(ctypes.c_void_p) == 8:
        class _MBI(ctypes.Structure):
            _fields_ = [
                ("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", wt.DWORD), ("__a1", wt.DWORD),
                ("RegionSize", ctypes.c_size_t), ("State", wt.DWORD),
                ("Protect", wt.DWORD), ("Type", wt.DWORD), ("__a2", wt.DWORD),
            ]
    else:
        class _MBI(ctypes.Structure):
            _fields_ = [
                ("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", wt.DWORD),
                ("RegionSize", ctypes.c_size_t), ("State", wt.DWORD),
                ("Protect", wt.DWORD), ("Type", wt.DWORD),
            ]
else:
    _MBI = None


def _setup_k32():
    if k32 is None:
        return
    k32.OpenProcess.restype = wt.HANDLE
    k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
    k32.VirtualQueryEx.restype = ctypes.c_size_t
    k32.VirtualQueryEx.argtypes = [wt.HANDLE, ctypes.c_void_p,
                                   ctypes.POINTER(_MBI), ctypes.c_size_t]
    k32.ReadProcessMemory.restype = wt.BOOL
    k32.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                      ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
    k32.CloseHandle.argtypes = [wt.HANDLE]
    k32.QueryFullProcessImageNameW.restype = wt.BOOL
    k32.QueryFullProcessImageNameW.argtypes = [wt.HANDLE, wt.DWORD, wt.LPWSTR,
                                               ctypes.POINTER(wt.DWORD)]


_setup_k32()
MEM_COMMIT, PAGE_NOACCESS, PAGE_GUARD, MEM_PRIVATE = 0x1000, 0x01, 0x100, 0x20000


def find_qqmusic_pids():
    try:
        out = subprocess.run(
            ["tasklist", "/FI", "IMAGENAME eq QQMusic.exe", "/FO", "CSV", "/NH"],
            capture_output=True, text=True, errors="ignore", timeout=15,
        ).stdout
    except Exception:
        return []
    return [int(m.group(1)) for m in re.finditer(r'"QQMusic\.exe","(\d+)"', out, re.I)]


def get_process_path(pid):
    if k32 is None:
        return None
    h = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not h:
        return None
    try:
        size = wt.DWORD(512)
        buf = ctypes.create_unicode_buffer(512)
        if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
            return buf.value
        return None
    finally:
        k32.CloseHandle(h)


def _read_private_memory(pid):
    if k32 is None or _MBI is None:
        raise RuntimeError("当前系统不支持读取 QQ 音乐进程内存（仅 Windows）")
    h = k32.OpenProcess(0x0410, False, pid)  # QUERY_INFORMATION | VM_READ
    if not h:
        raise RuntimeError("无法打开 QQMusic.exe (pid=%d)，错误码 %d"
                           % (pid, ctypes.get_last_error()))
    chunks = []
    addr = 0
    limit = 0x7FFFFFFFFFFF if ctypes.sizeof(ctypes.c_void_p) == 8 else 0x7FFFFFFF
    mbi = _MBI()
    try:
        while addr < limit:
            if k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi),
                                  ctypes.sizeof(mbi)) == 0:
                break
            base, size = (mbi.BaseAddress or 0), mbi.RegionSize
            if (mbi.State == MEM_COMMIT and mbi.Type == MEM_PRIVATE
                    and not (mbi.Protect & PAGE_NOACCESS)
                    and not (mbi.Protect & PAGE_GUARD)
                    and 0 < size <= 256 * 1024 * 1024):
                buf = ctypes.create_string_buffer(size)
                got = ctypes.c_size_t(0)
                if k32.ReadProcessMemory(h, ctypes.c_void_p(base), buf, size,
                                         ctypes.byref(got)):
                    chunks.append(buf.raw[:got.value])
            if size == 0:
                break
            addr = base + size
    finally:
        k32.CloseHandle(h)
    return b"".join(chunks)


def get_credentials():
    """从运行中的 QQ 音乐客户端内存取 uin / authst。"""
    if wt is None:
        raise RuntimeError("当前系统不支持读取 QQ 音乐进程内存（仅 Windows）")
    pids = find_qqmusic_pids()
    if not pids:
        raise RuntimeError("QQ 音乐客户端未运行，请先打开并登录")
    last_err = None
    for pid in pids:
        try:
            blob = _read_private_memory(pid)
        except Exception as exc:
            last_err = str(exc)
            continue
        auth = re.findall(rb'"authst"\s*:\s*"([A-Za-z0-9_\-+/=]{40,})"', blob)
        if not auth:
            last_err = "未能从客户端内存中读取登录态（可能未登录）"
            continue
        authst = max(set(auth), key=lambda x: (auth.count(x), len(x))).decode()
        uins = re.findall(rb"qqmusic_uin=(\d{5,12})", blob)
        uin = max(set(uins), key=lambda x: uins.count(x)).decode() if uins else None
        if not uin:
            m = re.findall(rb'"uin"\s*:\s*(\d{6,12})', blob)
            uin = max(set(m), key=lambda x: m.count(x)).decode() if m else None
        if not uin:
            last_err = "未能读取到 QQ 号 (uin)"
            continue
        return {"uin": int(uin), "authst": authst, "loginType": 3}
    raise RuntimeError(last_err or "未能读取 QQ 音乐登录态")


# ---------------------------------------------------------------------------
# ekey 获取：官方 GetEVkey 接口 + 客户端 SetEkey 捕获
# ---------------------------------------------------------------------------

def fetch_ekey(mid, filename, cred, platform="27"):
    payload = {
        "comm": {"authst": cred["authst"], "ct": "19", "cv": "2281",
                 "uin": str(cred["uin"]), "tmeLoginType": cred.get("loginType", 3)},
        "req_1": {
            "module": "music.vkey.GetEVkey",
            "method": "CgiGetEVkey",
            "param": {"filename": [filename], "guid": "10000", "songmid": [mid],
                      "songtype": [1], "uin": str(cred["uin"]), "loginflag": 1,
                      "platform": platform, "ctx": 1},
        },
    }
    req = urllib.request.Request(
        API_URL, data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", "User-Agent": UA})
    with urllib.request.urlopen(req, timeout=25) as r:
        body = json.loads(r.read())
    data = (body.get("req_1", {}).get("data", {}) or {})
    info = data.get("midurlinfo") or []
    if info and info[0].get("ekey"):
        return info[0]["ekey"]
    raise RuntimeError("接口未返回 ekey: result=%s msg=%r"
                       % (info[0].get("result") if info else None, data.get("msg")))


_CAPTURE_JS = r"""
(function () {
  var attempts = 0;
  function setup() {
    var mod = null;
    try { mod = Process.getModuleByName("QQMusicCommon.dll"); } catch (e) {}
    if (!mod) {
      if (++attempts < 50) { setTimeout(setup, 100); return; }
      send({ tag: "error", message: "QQMusicCommon.dll 未加载" });
      return;
    }
    function sym(n) { try { return mod.getExportByName(n); } catch (e) { return null; } }
    var aEkey = sym(EKEY_SYMBOL);
    if (aEkey) {
      Interceptor.attach(aEkey, {
        onEnter: function (args) {
          var len = args[1].toInt32();
          if (len <= 0 || len > 8192) return;
          var s = null;
          try { s = args[0].readUtf8String(len); } catch (e) {}
          if (s) send({ tag: "ekey", ekey: s });
        }
      });
    }
    send({ tag: "ready", ekey: !!aEkey });
  }
  setup();
})();
""".replace("EKEY_SYMBOL", json.dumps(EKEY_SYMBOL))


def _find_switch_song(path):
    """找一个同目录的其它音频文件，用于让客户端切歌、重新触发取密钥。"""
    folder = os.path.dirname(os.path.abspath(path))
    target = os.path.normcase(os.path.abspath(path))
    exts = (".flac", ".ogg", ".mp3", ".m4a", ".mflac", ".mgg", ".mmp4")
    try:
        names = sorted(os.listdir(folder))
    except OSError:
        return None
    for name in names:
        p = os.path.join(folder, name)
        if os.path.normcase(os.path.abspath(p)) == target or not os.path.isfile(p):
            continue
        if name.lower().endswith(exts):
            return p
    return None


class _CaptureUnavailable(RuntimeError):
    """该 PID 无法用于捕获（例如未加载 QQMusicCommon.dll），可尝试其它 PID。"""


def _capture_with_pid(frida, pid, path, head, timeout=20.0, log=print):
    try:
        session = frida.attach(pid)
    except Exception as exc:
        raise _CaptureUnavailable("附加 PID %s 失败: %s" % (pid, exc))
    exe_path = get_process_path(pid) or "QQMusic.exe"

    lock = threading.Lock()
    ready = threading.Event()
    found = []
    error = []

    def on_message(message, data):
        if message.get("type") == "error":
            error.append(message.get("description") or "脚本错误")
            ready.set()
            return
        p = message.get("payload") or {}
        tag = p.get("tag")
        if tag == "ready":
            if not p.get("ekey"):
                error.append("未找到 SetEkey 导出符号")
            ready.set()
        elif tag == "error":
            error.append(p.get("message") or "脚本错误")
            ready.set()
        elif tag == "ekey":
            ekey = p.get("ekey")
            if ekey and probe_ekey(ekey, head):
                with lock:
                    if not found:
                        found.append(ekey)

    try:
        script = session.create_script(_CAPTURE_JS)
        script.on("message", on_message)
        script.load()
        if not ready.wait(8) or error:
            detail = "; ".join(error) if error else "等待超时"
            if any("QQMusicCommon.dll 未加载" in e for e in error):
                raise _CaptureUnavailable("PID %s 未加载 QQMusicCommon.dll" % pid)
            raise RuntimeError("捕获脚本未就绪: %s" % detail)

        def trigger_and_wait(file_path, wait):
            try:
                subprocess.Popen([exe_path, str(file_path)])
            except Exception as exc:
                raise RuntimeError("启动 QQ 音乐打开文件失败: %s" % exc)
            deadline = time.time() + wait
            while time.time() < deadline:
                with lock:
                    if found:
                        return True
                time.sleep(0.2)
            return False

        if trigger_and_wait(path, timeout):
            return found[0]
        switch = _find_switch_song(path)
        if switch:
            log("      客户端未重新下发密钥，自动切换歌曲后重试...")
            try:
                subprocess.Popen([exe_path, str(switch)])
            except Exception:
                pass
            time.sleep(2.0)
        if trigger_and_wait(path, max(12.0, timeout - 5)):
            return found[0]
        raise RuntimeError("未能从客户端自动取到密钥（可直接重新运行本脚本重试）")
    finally:
        try:
            session.detach()
        except Exception:
            pass


def capture_ekey_via_client(path, head, timeout=20.0, log=print):
    """挂 SetEkey，让客户端打开该文件，自动截获能解开该文件的 ekey。"""
    try:
        import frida
    except ImportError:
        raise RuntimeError("接口未取到 ekey，且未安装 frida（pip install frida）"
                           "无法从客户端捕获")
    pids = find_qqmusic_pids()
    if not pids:
        raise RuntimeError("QQ 音乐客户端未运行，无法捕获 ekey")
    errors = []
    for pid in pids:
        try:
            return _capture_with_pid(frida, pid, path, head, timeout, log)
        except Exception as exc:
            errors.append(str(exc))
    raise RuntimeError("；".join(errors) if errors else "附加 QQ 音乐失败")


# ---------------------------------------------------------------------------
# QMC2 算法（来源：jur10n/qqmusic-to-mp3 qmc2.py）
# ---------------------------------------------------------------------------

def _be_read(b, o):
    return int.from_bytes(b[o:o + 4], "big")


def _be_write(b, o, v):
    b[o] = (v >> 24) & 0xff
    b[o + 1] = (v >> 16) & 0xff
    b[o + 2] = (v >> 8) & 0xff
    b[o + 3] = v & 0xff


def _tea_block_dec(block, k):
    v0 = _be_read(block, 0)
    v1 = _be_read(block, 4)
    m = 0xffffffff
    delta = 0x9E3779B9
    sm = 0xE3779B90
    for _ in range(16):
        t1 = ((v0 << 4) + k[2]) & m
        t2 = (v0 + sm) & m
        t3 = ((v0 >> 5) + k[3]) & m
        v1 = (v1 - (t1 ^ t2 ^ t3)) & m
        t1 = ((v1 << 4) + k[0]) & m
        t2 = (v1 + sm) & m
        t3 = ((v1 >> 5) + k[1]) & m
        v0 = (v0 - (t1 ^ t2 ^ t3)) & m
        sm = (sm - delta) & m
    _be_write(block, 0, v0 & m)
    _be_write(block, 4, v1 & m)


def tencent_tea_dec(data, key):
    if len(data) % 8 != 0 or len(data) < 16:
        raise ValueError("tea: 长度非法")
    tk = [_be_read(key, 0), _be_read(key, 4), _be_read(key, 8), _be_read(key, 12)]
    dest = bytearray(data[:8])
    _tea_block_dec(dest, tk)
    pad_len = dest[0] & 0x07
    out_len = len(data) - 1 - pad_len - 2 - 7
    if out_len < 0:
        raise ValueError("tea: outLen<0")
    out = bytearray(out_len)
    iv_prev = bytearray(8)
    state = {"in_pos": 8, "dest_idx": 1 + pad_len}

    def crypt_block():
        iv_prev[:] = data[state["in_pos"] - 8:state["in_pos"]]
        for i in range(8):
            dest[i] ^= data[state["in_pos"] + i]
        _tea_block_dec(dest, tk)
        state["in_pos"] += 8
        state["dest_idx"] = 0

    i = 1
    while i <= 2:
        if state["dest_idx"] < 8:
            state["dest_idx"] += 1
            i += 1
        else:
            crypt_block()
    op = 0
    while op < out_len:
        if state["dest_idx"] < 8:
            out[op] = dest[state["dest_idx"]] ^ iv_prev[state["dest_idx"]]
            state["dest_idx"] += 1
            op += 1
        else:
            crypt_block()
    checked = 0
    while checked < 7:
        if state["dest_idx"] < 8:
            if (dest[state["dest_idx"]] ^ iv_prev[state["dest_idx"]]) != 0:
                raise ValueError("tea: zero padding invalid")
            state["dest_idx"] += 1
            checked += 1
        else:
            crypt_block()
    return bytes(out)


SIMPLE_KEY = bytes([0x69, 0x56, 0x46, 0x38, 0x2B, 0x20, 0x15, 0x0B])
V2K1 = bytes([0x33, 0x38, 0x36, 0x5A, 0x4A, 0x59, 0x21, 0x40,
              0x23, 0x2A, 0x24, 0x25, 0x5E, 0x26, 0x29, 0x28])
V2K2 = bytes([0x2A, 0x2A, 0x23, 0x21, 0x28, 0x23, 0x24, 0x25,
              0x26, 0x5E, 0x61, 0x31, 0x63, 0x5A, 0x2C, 0x54])
V2P = b"QQMusic EncV2,Key:"


def _b64d(s):
    s = s.encode() if isinstance(s, str) else s
    return base64.b64decode(s + b"=" * (-len(s) % 4))


def derive_key(ekey_b64):
    """把 ekey（base64 串）还原成最终解密密钥字节。"""
    dec = _b64d(ekey_b64)
    if dec[:len(V2P)] == V2P:
        buf = tencent_tea_dec(dec[len(V2P):], V2K1)
        buf = tencent_tea_dec(buf, V2K2)
        dec = _b64d(buf)
    if len(dec) < 16:
        raise ValueError("ekey 过短")
    tk = bytearray(16)
    for i in range(8):
        tk[2 * i] = SIMPLE_KEY[i]
        tk[2 * i + 1] = dec[i]
    try:
        body = tencent_tea_dec(dec[8:], bytes(tk))
    except ValueError:
        return dec
    return dec[:8] + body


def _map_mask(key, off):
    if off > 0x7FFF:
        off %= 0x7FFF
    size = len(key)
    idx = (off * off + 71214) % size
    v = key[idx] & 0xff
    r = ((idx & 7) + 4) % 8
    # musicex 的历史实现是 (v << r) | (v >> r)，并非标准循环右移，需保持原样
    return ((v << r) | (v >> r)) & 0xff if r else v


def map_decrypt(buf, key, off0=0):
    for i in range(len(buf)):
        buf[i] ^= _map_mask(key, off0 + i)
    return buf


class RC4:
    """QMC2 的伪 RC4：前 128 字节用密钥表查找，其后按 5120 字节分段重新计算 skip。"""
    SEG = 5120
    FIRST = 128

    def __init__(self, key):
        self.key = key
        n = len(key)
        self.n = n
        box = [i & 0xff for i in range(n)]
        j = 0
        for i in range(n):
            j = (j + (box[i] & 0xff) + (key[i % n] & 0xff)) % n
            box[i], box[j] = box[j], box[i]
        self.box = box
        h = 1
        for i in range(n):
            v = key[i] & 0xff
            if v == 0:
                continue
            nxt = (h * v) & 0xffffffff
            if nxt == 0 or nxt <= h:
                break
            h = nxt
        self.hash = h

    def _seg_skip(self, id_):
        seed = self.key[id_ % self.n] & 0xff
        if seed == 0:
            return 0
        return int((self.hash / ((id_ + 1) * seed)) * 100) % self.n

    def _a_into(self, buf, off, length, offset):
        b = self.box[:]
        j = 0
        k = 0
        skip_len = (offset % self.SEG) + self._seg_skip(offset // self.SEG)
        i = -skip_len
        while i < length:
            j = (j + 1) % self.n
            k = ((b[j] & 0xff) + k) % self.n
            b[j], b[k] = b[k], b[j]
            if i >= 0:
                buf[off + i] ^= b[((b[j] & 0xff) + (b[k] & 0xff)) % self.n] & 0xff
            i += 1

    def decrypt_into(self, buf, off0=0):
        offset = off0
        to = len(buf)
        proc = 0
        if offset < self.FIRST:
            bs = min(to, self.FIRST - offset)
            for i in range(bs):
                buf[proc + i] ^= self.key[self._seg_skip(offset + i)] & 0xff
            offset += bs
            to -= bs
            proc += bs
            if to == 0:
                return
        if offset % self.SEG != 0:
            bs = min(to, self.SEG - offset % self.SEG)
            self._a_into(buf, proc, bs, offset)
            offset += bs
            to -= bs
            proc += bs
            if to == 0:
                return
        while to > self.SEG:
            self._a_into(buf, proc, self.SEG, offset)
            offset += self.SEG
            to -= self.SEG
            proc += self.SEG
        if to > 0:
            self._a_into(buf, proc, to, offset)


def detect_fmt(b):
    if b[:3] == b"ID3":
        return "mp3"
    if b[:4] == b"fLaC":
        return "flac"
    if b[:4] == b"OggS":
        return "ogg"
    if b[4:8] == b"ftyp":
        return "m4a"
    if b[0] == 0xFF and b[1] in (0xF2, 0xF3, 0xFB):
        return "mp3"
    return "bin"


def _make_cipher(ekey):
    rk = derive_key(ekey)
    return rk, (RC4(rk) if len(rk) > 300 else None)


def _decrypt_chunk(chunk, rk, cipher, offset):
    buf = bytearray(chunk)
    if cipher is not None:
        cipher.decrypt_into(buf, offset)
    else:
        map_decrypt(buf, rk, offset)
    return buf


def probe_ekey(ekey, head):
    """拿候选 ekey 试解文件头，能解出已知容器魔数才算匹配。"""
    try:
        rk, cipher = _make_cipher(ekey)
        buf = _decrypt_chunk(head, rk, cipher, 0)
        return detect_fmt(bytes(buf)) != "bin"
    except Exception:
        return False


# ---------------------------------------------------------------------------
# ekey 缓存与解析
# ---------------------------------------------------------------------------

def _cache_path():
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "ekey_cache.json")


def _load_cache(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_cache(path, key_id, ekey):
    tmp = "%s.%d.tmp" % (path, os.getpid())
    try:
        data = _load_cache(path)
        data[key_id] = {"ekey": ekey, "exp": time.time() + CACHE_TTL}
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f)
        os.replace(tmp, path)
    except Exception:
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except Exception:
            pass


def resolve_ekey(meta, head, use_cache=True, cred_box=None, log=print):
    key_id = "%s|%s" % (meta["mid"], meta["filename"])
    cache_path = _cache_path()
    if use_cache:
        hit = _load_cache(cache_path).get(key_id)
        if isinstance(hit, dict) and hit.get("ekey"):
            if hit.get("exp", 0) > time.time() + 60 and probe_ekey(hit["ekey"], head):
                log("      使用缓存密钥")
                return hit["ekey"]
            log("      缓存密钥已过期或失效，自动重新获取")

    api_errors = []
    if wt is None:
        api_errors.append("非 Windows 环境")
    else:
        if cred_box is None:
            cred_box = {}
        if "cred" not in cred_box:
            try:
                cred_box["cred"] = get_credentials()
            except Exception as exc:
                cred_box["cred"] = None
                cred_box["err"] = str(exc)
        cred = cred_box.get("cred")
        if cred is None:
            api_errors.append(cred_box.get("err") or "读取登录态失败")
        else:
            for platform in ("27", "20"):
                try:
                    ek = fetch_ekey(meta["mid"], meta["filename"], cred, platform)
                    if probe_ekey(ek, head):
                        if use_cache:
                            _save_cache(cache_path, key_id, ek)
                        log("      通过官方 GetEVkey 接口获取 ekey")
                        return ek
                    api_errors.append("platform=%s 返回的 ekey 无法解开该文件" % platform)
                except Exception as exc:
                    api_errors.append("platform=%s: %s" % (platform, exc))

    log("      官方接口未返回可用密钥（%s）" % "; ".join(api_errors))
    log("      自动改为通过 QQ 音乐客户端获取密钥（会打开一次该文件）...")
    try:
        ek = capture_ekey_via_client(meta["path"], head, log=log)
    except Exception as exc:
        raise RuntimeError(
            "未能自动获取歌曲密钥：%s。请确认 QQ 音乐已打开并登录、该歌曲能正常播放后"
            "重试；仍失败请携带以上日志到社区反馈。" % exc)
    if use_cache:
        _save_cache(cache_path, key_id, ek)
    return ek


# ---------------------------------------------------------------------------
# 流式解密
# ---------------------------------------------------------------------------

OUT_AUDIO_EXTS = tuple(EXT_MAP.values())


def decrypt_file(path, meta, out_dir, ekey, out_file=None, log=print):
    rk, cipher = _make_cipher(ekey)
    total = meta["audio_len"]
    if total <= 0:
        raise RuntimeError("音频长度无效，文件可能已损坏")
    stem = os.path.splitext(os.path.basename(path))[0]

    with open(path, "rb") as fh:
        first = fh.read(min(CHUNK, total))
        first_plain = _decrypt_chunk(first, rk, cipher, 0)
        fmt = detect_fmt(bytes(first_plain[:16]))
        if fmt == "bin":
            raise RuntimeError("解密后无法识别音频头（密钥失效或文件损坏，请重试）")
        if out_file:
            want_ext = os.path.splitext(out_file)[1].lower()
            if want_ext and want_ext != EXT_MAP[fmt]:
                raise RuntimeError(
                    "指定的输出文件名扩展名 %s 与实际解密格式 %s 不一致（本工具不转码）"
                    % (want_ext, EXT_MAP[fmt]))
            out_path = out_file
            parent = os.path.dirname(os.path.abspath(out_path))
            if parent:
                os.makedirs(parent, exist_ok=True)
        else:
            os.makedirs(out_dir, exist_ok=True)
            out_path = os.path.join(out_dir, stem + EXT_MAP[fmt])
        if os.path.exists(out_path):
            log("      目标已存在，跳过: %s" % out_path)
            return None
        tmp_path = out_path + ".part"
        done = 0
        try:
            with open(tmp_path, "wb") as fo:
                fo.write(first_plain)
                done = len(first)
                next_report = 0.1
                while done < total:
                    chunk = fh.read(min(CHUNK, total - done))
                    if not chunk:
                        break
                    fo.write(_decrypt_chunk(chunk, rk, cipher, done))
                    done += len(chunk)
                    frac = done / total
                    if frac >= next_report or done >= total:
                        sys.stdout.write("\r      解密中 %5.1f%% (%.1f/%.1f MB)"
                                         % (frac * 100, done / 1e6, total / 1e6))
                        sys.stdout.flush()
                        next_report = min(1.0, next_report + 0.1)
                if done < total:
                    sys.stdout.write("\n")
                    sys.stdout.flush()
                    raise RuntimeError(
                        "源文件不完整：实际读取 %d 字节，预期 %d 字节（文件可能损坏或被截断）"
                        % (done, total))
                sys.stdout.write("\n")
                sys.stdout.flush()
            os.replace(tmp_path, out_path)
        except BaseException:
            try:
                if os.path.exists(tmp_path):
                    os.remove(tmp_path)
            except Exception:
                pass
            raise
    return {"path": out_path, "format": fmt, "bytes": total}


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _is_audio(name):
    return name.lower().endswith(AUDIO_EXTS)


def _collect_from_dir(folder, targets):
    for root, _dirs, files in os.walk(folder):
        for name in sorted(files):
            if _is_audio(name):
                targets.append(os.path.join(root, name))


def _collect_targets(args, script_dir):
    targets = []
    raw_sources = []
    if args.input:
        if isinstance(args.input, (list, tuple)):
            raw_sources.extend(args.input)
        else:
            raw_sources.append(args.input)
    raw_sources.extend(args.paths)
    if not raw_sources:
        raw_sources = [script_dir]

    for raw in raw_sources:
        src = raw.strip().strip('"')
        if not src:
            continue
        if any(ch in src for ch in "*?"):
            # 单独 "*"（无目录部分）以脚本所在文件夹为基准；"目录\*" 以该目录为基准
            pattern = src if os.path.dirname(src) else os.path.join(script_dir, src)
            matches = sorted(glob.glob(pattern))
            if not matches:
                print("通配符未匹配到任何文件: %s" % raw)
                continue
            for m in matches:
                if os.path.isdir(m):
                    _collect_from_dir(m, targets)
                elif os.path.isfile(m) and _is_audio(m):
                    targets.append(m)
        elif os.path.isdir(src):
            _collect_from_dir(src, targets)
        elif os.path.isfile(src):
            if _is_audio(src):
                targets.append(src)
            else:
                print("不支持的文件类型，跳过: %s" % src)
        else:
            print("路径不存在: %s" % raw)
            print("      提示：若路径含空格、& 等特殊字符，请用英文双引号包住；"
                  "拖拽文件/文件夹不受影响。")
    # 去重并保持顺序
    seen = set()
    uniq = []
    for t in targets:
        key = os.path.normcase(os.path.abspath(t))
        if key not in seen:
            seen.add(key)
            uniq.append(t)
    return uniq


def main():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except Exception:
            pass

    parser = argparse.ArgumentParser(
        description="解密 QQ 音乐 musicex 格式音频（.mflac/.mgg/.mmp4）")
    parser.add_argument("paths", nargs="*",
                        help="要处理的文件、目录或通配符，可传多个（默认处理脚本所在目录）")
    parser.add_argument("-i", "--input", action="append",
                        help="输入：单个文件 / 目录 / 通配符（* 表示脚本所在文件夹，目录\\* 等同目录），可重复指定")
    parser.add_argument("-o", "--output",
                        help="输出目录；只处理单个文件时也可给输出文件名（.flac/.ogg/.m4a/.mp3）")
    parser.add_argument("--no-cache", action="store_true", help="不读取/不写入 ekey_cache.json")
    args = parser.parse_args()

    script_dir = os.path.dirname(os.path.abspath(__file__))
    targets = _collect_targets(args, script_dir)
    if not targets:
        print("没有找到可处理的 .mflac/.mgg/.mmp4 文件")
        return 0

    output_is_file = bool(args.output and not os.path.isdir(args.output)
                          and os.path.splitext(args.output)[1].lower() in OUT_AUDIO_EXTS)
    if (args.output and not output_is_file and os.path.exists(args.output)
            and not os.path.isdir(args.output)):
        print("-o 指向的是一个已存在的文件，请指定输出目录或音频文件名（.flac/.ogg/.m4a/.mp3）")
        return 2
    if output_is_file and len(targets) > 1:
        print("-o 后面是输出文件名，但本次有 %d 个待处理文件；请改为指定输出目录"
              % len(targets))
        return 2

    cred_box = {}
    ok = skipped = failed = 0
    for path in targets:
        name = os.path.basename(path)
        print("[文件] %s" % name)
        try:
            meta = parse_musicex_footer(path)
            print("      songmid=%s filename=%s 音频=%.2f MB"
                  % (meta["mid"], meta["filename"], meta["audio_len"] / 1e6))

            out_file = None
            if output_is_file:
                out_file = os.path.abspath(args.output)
                if os.path.exists(out_file):
                    print("      目标已存在，跳过: %s" % out_file)
                    skipped += 1
                    continue
                out_dir = os.path.dirname(out_file)
            else:
                out_dir = args.output or os.path.dirname(os.path.abspath(path))
                guess_ext = SOURCE_GUESS_EXT.get(os.path.splitext(name)[1].lower())
                if guess_ext:
                    guess_out = os.path.join(out_dir, os.path.splitext(name)[0] + guess_ext)
                    if os.path.exists(guess_out):
                        print("      目标已存在，跳过: %s" % guess_out)
                        skipped += 1
                        continue

            with open(path, "rb") as f:
                head = f.read(32)
            ekey = resolve_ekey(meta, head, not args.no_cache, cred_box)
            result = decrypt_file(path, meta, out_dir, ekey, out_file=out_file)
            if result is None:
                skipped += 1
            else:
                print("      完成: %s (%s, %.1f MB)"
                      % (result["path"], result["format"], result["bytes"] / 1e6))
                ok += 1
        except Exception as exc:
            print("      失败: %s" % exc)
            failed += 1

    print("全部完成: 成功 %d, 跳过 %d, 失败 %d" % (ok, skipped, failed))
    return 0 if failed == 0 else 2


if __name__ == "__main__":
    sys.exit(main())
