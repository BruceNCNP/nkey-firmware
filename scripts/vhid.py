"""Vendor HID Frame64 transport for the nkey firmware test CLI.

Speaks the custom vendor interface (usage page 0xFF00, 64-byte reports, no
Report ID) with the Win32 HID API. No third-party packages.
"""

from __future__ import annotations

import ctypes
import sys
import time
from ctypes import wintypes
from dataclasses import dataclass

FRAME_SIZE = 64
FRAME_PAYLOAD = 56
FRAME_MAX_PAYLOAD = 14336
FLAG_CONT = 0x01
FLAG_ENCRYPTED = 0x04
FLAG_RESERVED = 0xF8
CID_HOST_RESERVED = 0x00000000
CID_DEV_RESERVED = 0x80000000

CMD1_SYS = 0x00
CMD1_MAINT = 0x01
CMD1_INDEX = 0x10
CMD1_PASSWD = 0x11
CMD1_SSH = 0x12
CMD1_EVT = 0xFF

CMD2_DEV_INFO = 0x01
CMD2_PHY_READ = 0x03
CMD2_PHY_WRITE = 0x04
CMD2_CHAN_EXCHANGE = 0xE1
CMD2_INDEX_PUT = 0x01
CMD2_INDEX_DEL = 0x02
CMD2_INDEX_LIST = 0x03
CMD2_PASSWD_WRITE = 0x01
CMD2_PASSWD_DELETE = 0x02
CMD2_PASSWD_LIST = 0x04
CMD2_SSH_CREATE = 0x01
CMD2_SSH_DELETE = 0x02
CMD2_SSH_LIST = 0x04

EVT_AUTH_PROMPT = 0x01
EVT_AUTH_RESULT = 0x02

STATUS_OK = 0x00
STATUS_ERR_BAD_PARAM = 0x01
STATUS_ERR_UNSUPPORTED_CMD = 0x02
STATUS_ERR_INVALID_STATE = 0x03
STATUS_ERR_AUTH_REQUIRED = 0x04
STATUS_ERR_AUTH_TIMEOUT = 0x05
STATUS_ERR_AUTH_CANCELED = 0x06
STATUS_ERR_BUSY = 0x07
STATUS_ERR_STORAGE = 0x08
STATUS_ERR_CRYPTO = 0x09
STATUS_ERR_INTERNAL = 0xFF

STATUS_NAME = {
    STATUS_OK: "ok",
    STATUS_ERR_BAD_PARAM: "bad param",
    STATUS_ERR_UNSUPPORTED_CMD: "unsupported",
    STATUS_ERR_INVALID_STATE: "invalid state",
    STATUS_ERR_AUTH_REQUIRED: "auth required",
    STATUS_ERR_AUTH_TIMEOUT: "auth timeout",
    STATUS_ERR_AUTH_CANCELED: "auth canceled",
    STATUS_ERR_BUSY: "busy",
    STATUS_ERR_STORAGE: "storage",
    STATUS_ERR_CRYPTO: "crypto",
    STATUS_ERR_INTERNAL: "internal",
}

USAGE_PAGE_VENDOR = 0xFF00
# First reports must arrive quickly. A button prompt extends the deadline.
FIRST_REPLY_S = 3.0


class VhidError(Exception):
    def __init__(self, cmd1: int, cmd2: int, status: int, data: bytes = b""):
        self.cmd1 = cmd1
        self.cmd2 = cmd2
        self.status = status
        self.data = data
        extra = ""
        if data:
            extra = " " + data.decode("utf-8", "replace")
        name = STATUS_NAME.get(status, f"0x{status:02x}")
        super().__init__(f"{cmd1:02x}/{cmd2:02x} {name}{extra}")


@dataclass
class Response:
    cmd1: int
    cmd2: int
    status: int
    data: bytes


@dataclass
class _Message:
    cid: int
    data: bytes
    encrypted: bool


class FrameRx:
    """Host-side reassembly. Matches frame64_rx_ingest for one message stream."""

    def __init__(self) -> None:
        self._slots: dict[int, dict] = {}

    def ingest(self, frame: bytes) -> _Message | None:
        if len(frame) < FRAME_SIZE:
            return None
        frame = frame[:FRAME_SIZE]
        cid = int.from_bytes(frame[0:4], "big")
        flags = frame[4]
        bcnt = int.from_bytes(frame[5:7], "big")
        seq = frame[7]
        chunk = frame[8:8 + FRAME_PAYLOAD]
        if flags & FLAG_RESERVED:
            return None
        if cid in (CID_HOST_RESERVED, CID_DEV_RESERVED):
            return None
        encrypted = bool(flags & FLAG_ENCRYPTED)
        if flags & FLAG_CONT:
            return self._cont(cid, bcnt, seq, encrypted, chunk)
        if seq != 0x00 or bcnt > FRAME_MAX_PAYLOAD:
            return None
        if encrypted and bcnt < 28:
            return None
        if bcnt <= FRAME_PAYLOAD:
            self._slots.pop(cid, None)
            return _Message(cid, chunk[:bcnt], encrypted)
        self._slots[cid] = {
            "total": bcnt,
            "seq": 1,
            "buf": bytearray(chunk),
            "enc": encrypted,
        }
        return None

    def _cont(self, cid: int, bcnt: int, seq: int, encrypted: bool, chunk: bytes) -> _Message | None:
        slot = self._slots.get(cid)
        if (
            slot is None
            or seq == 0
            or seq != slot["seq"]
            or bcnt != slot["total"]
            or encrypted != slot["enc"]
        ):
            self._slots.pop(cid, None)
            return None
        take = min(FRAME_PAYLOAD, slot["total"] - len(slot["buf"]))
        slot["buf"] += chunk[:take]
        slot["seq"] = (slot["seq"] + 1) & 0xFF
        if len(slot["buf"]) != slot["total"]:
            return None
        data = bytes(slot["buf"])
        enc = slot["enc"]
        self._slots.pop(cid, None)
        return _Message(cid, data, enc)


def encode_frames(cid: int, data: bytes, base_flags: int = 0) -> list[bytes]:
    if cid in (CID_HOST_RESERVED, CID_DEV_RESERVED) or not (0 < cid <= 0xFFFFFFFF):
        raise ValueError(f"bad cid 0x{cid:08x}")
    if base_flags & FLAG_RESERVED:
        raise ValueError("reserved frame flags")
    length = len(data)
    if length > FRAME_MAX_PAYLOAD:
        raise ValueError("payload too large")
    need = 1 if length == 0 else (length + FRAME_PAYLOAD - 1) // FRAME_PAYLOAD
    frames: list[bytes] = []
    offset = 0
    for seq in range(need):
        frame = bytearray(FRAME_SIZE)
        frame[0:4] = cid.to_bytes(4, "big")
        flags = base_flags | (FLAG_CONT if seq else 0)
        frame[4] = flags
        frame[5:7] = length.to_bytes(2, "big")
        frame[7] = seq & 0xFF
        take = min(FRAME_PAYLOAD, length - offset)
        if take:
            frame[8:8 + take] = data[offset:offset + take]
        offset += take
        frames.append(bytes(frame))
    return frames


def _require_windows() -> None:
    if sys.platform != "win32":
        raise OSError("Vendor HID scripts use the Win32 HID API")


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", wintypes.BYTE * 8),
    ]


class _InterfaceData(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("InterfaceClassGuid", _GUID),
        ("Flags", wintypes.DWORD),
        ("Reserved", ctypes.c_void_p),
    ]


class _HidCaps(ctypes.Structure):
    _fields_ = [
        ("Usage", wintypes.USHORT),
        ("UsagePage", wintypes.USHORT),
        ("InputReportByteLength", wintypes.USHORT),
        ("OutputReportByteLength", wintypes.USHORT),
        ("FeatureReportByteLength", wintypes.USHORT),
        ("Reserved", wintypes.USHORT * 17),
        ("NumberLinkCollectionNodes", wintypes.USHORT),
        ("NumberInputButtonCaps", wintypes.USHORT),
        ("NumberInputValueCaps", wintypes.USHORT),
        ("NumberInputDataIndices", wintypes.USHORT),
        ("NumberOutputButtonCaps", wintypes.USHORT),
        ("NumberOutputValueCaps", wintypes.USHORT),
        ("NumberOutputDataIndices", wintypes.USHORT),
        ("NumberFeatureButtonCaps", wintypes.USHORT),
        ("NumberFeatureValueCaps", wintypes.USHORT),
        ("NumberFeatureDataIndices", wintypes.USHORT),
    ]


class _Overlapped(ctypes.Structure):
    _fields_ = [
        ("Internal", ctypes.c_void_p),
        ("InternalHigh", ctypes.c_void_p),
        ("Offset", wintypes.DWORD),
        ("OffsetHigh", wintypes.DWORD),
        ("hEvent", wintypes.HANDLE),
    ]


_HIDP_STATUS_SUCCESS = 0x00110000
_DIGCF_PRESENT = 0x00000002
_DIGCF_DEVICEINTERFACE = 0x00000010
_GENERIC_READ = 0x80000000
_GENERIC_WRITE = 0x40000000
_FILE_SHARE_READ = 0x00000001
_FILE_SHARE_WRITE = 0x00000002
_OPEN_EXISTING = 3
_FILE_FLAG_OVERLAPPED = 0x40000000
_ERROR_IO_PENDING = 997
_WAIT_OBJECT_0 = 0
_INVALID_HANDLE = ctypes.c_void_p(-1).value


def _win() -> tuple[ctypes.WinDLL, ctypes.WinDLL, ctypes.WinDLL]:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    setupapi = ctypes.WinDLL("setupapi", use_last_error=True)
    hid = ctypes.WinDLL("hid", use_last_error=True)
    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    ]
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
    kernel32.CreateEventW.restype = wintypes.HANDLE
    kernel32.ResetEvent.argtypes = [wintypes.HANDLE]
    kernel32.ResetEvent.restype = wintypes.BOOL
    kernel32.ReadFile.argtypes = [
        wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(_Overlapped),
    ]
    kernel32.ReadFile.restype = wintypes.BOOL
    kernel32.WriteFile.argtypes = kernel32.ReadFile.argtypes
    kernel32.WriteFile.restype = wintypes.BOOL
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.GetOverlappedResult.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(_Overlapped), ctypes.POINTER(wintypes.DWORD), wintypes.BOOL,
    ]
    kernel32.GetOverlappedResult.restype = wintypes.BOOL
    kernel32.CancelIoEx.argtypes = [wintypes.HANDLE, ctypes.POINTER(_Overlapped)]
    kernel32.CancelIoEx.restype = wintypes.BOOL
    setupapi.SetupDiGetClassDevsW.argtypes = [
        ctypes.POINTER(_GUID), wintypes.LPCWSTR, wintypes.HWND, wintypes.DWORD,
    ]
    setupapi.SetupDiGetClassDevsW.restype = wintypes.HANDLE
    setupapi.SetupDiEnumDeviceInterfaces.argtypes = [
        wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(_GUID), wintypes.DWORD,
        ctypes.POINTER(_InterfaceData),
    ]
    setupapi.SetupDiEnumDeviceInterfaces.restype = wintypes.BOOL
    setupapi.SetupDiGetDeviceInterfaceDetailW.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(_InterfaceData), ctypes.c_void_p,
        wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p,
    ]
    setupapi.SetupDiGetDeviceInterfaceDetailW.restype = wintypes.BOOL
    setupapi.SetupDiDestroyDeviceInfoList.argtypes = [wintypes.HANDLE]
    setupapi.SetupDiDestroyDeviceInfoList.restype = wintypes.BOOL
    hid.HidD_GetHidGuid.argtypes = [ctypes.POINTER(_GUID)]
    hid.HidD_GetPreparsedData.argtypes = [wintypes.HANDLE, ctypes.POINTER(ctypes.c_void_p)]
    hid.HidD_GetPreparsedData.restype = wintypes.BOOL
    hid.HidD_FreePreparsedData.argtypes = [ctypes.c_void_p]
    hid.HidD_FreePreparsedData.restype = wintypes.BOOL
    hid.HidP_GetCaps.argtypes = [ctypes.c_void_p, ctypes.POINTER(_HidCaps)]
    hid.HidP_GetCaps.restype = ctypes.c_long
    hid.HidD_SetNumInputBuffers.argtypes = [wintypes.HANDLE, wintypes.ULONG]
    hid.HidD_SetNumInputBuffers.restype = wintypes.BOOL
    return kernel32, setupapi, hid


def _hid_paths() -> list[str]:
    kernel32, setupapi, hid = _win()
    guid = _GUID()
    hid.HidD_GetHidGuid(ctypes.byref(guid))
    devs = setupapi.SetupDiGetClassDevsW(
        ctypes.byref(guid), None, None, _DIGCF_PRESENT | _DIGCF_DEVICEINTERFACE,
    )
    if not devs or devs == _INVALID_HANDLE:
        raise OSError("SetupDiGetClassDevsW failed")
    paths: list[str] = []
    index = 0
    try:
        while True:
            iface = _InterfaceData()
            iface.cbSize = ctypes.sizeof(iface)
            if not setupapi.SetupDiEnumDeviceInterfaces(
                devs, None, ctypes.byref(guid), index, ctypes.byref(iface),
            ):
                break
            index += 1
            need = wintypes.DWORD(0)
            setupapi.SetupDiGetDeviceInterfaceDetailW(
                devs, ctypes.byref(iface), None, 0, ctypes.byref(need), None,
            )
            if need.value < 8:
                continue
            buf = ctypes.create_string_buffer(need.value)
            # Fixed header is 8 bytes on 64-bit Windows (cbSize plus padding).
            header = 8 if ctypes.sizeof(ctypes.c_void_p) == 8 else 6
            ctypes.cast(buf, ctypes.POINTER(wintypes.DWORD))[0] = header
            if not setupapi.SetupDiGetDeviceInterfaceDetailW(
                devs, ctypes.byref(iface), buf, need, ctypes.byref(need), None,
            ):
                continue
            raw = buf.raw[header:]
            path = raw.decode("utf-16le", "ignore").split("\x00", 1)[0]
            if path:
                paths.append(path)
    finally:
        setupapi.SetupDiDestroyDeviceInfoList(devs)
    return paths


def _open_handle(path: str, overlapped: bool) -> wintypes.HANDLE:
    kernel32, _setupapi, _hid = _win()
    flags = _FILE_FLAG_OVERLAPPED if overlapped else 0
    handle = kernel32.CreateFileW(
        path,
        _GENERIC_READ | _GENERIC_WRITE,
        _FILE_SHARE_READ | _FILE_SHARE_WRITE,
        None,
        _OPEN_EXISTING,
        flags,
        None,
    )
    return handle


def _caps(handle) -> _HidCaps | None:
    _kernel32, _setupapi, hid = _win()
    preparsed = ctypes.c_void_p()
    if not hid.HidD_GetPreparsedData(handle, ctypes.byref(preparsed)):
        return None
    try:
        caps = _HidCaps()
        status = hid.HidP_GetCaps(preparsed, ctypes.byref(caps)) & 0xFFFFFFFF
        if status != _HIDP_STATUS_SUCCESS:
            return None
        return caps
    finally:
        hid.HidD_FreePreparsedData(preparsed)


class HidDevice:
    def __init__(self, handle, in_len: int, out_len: int) -> None:
        self._k32, _setup, self._hid = _win()
        self._handle = handle
        self._in_len = in_len
        self._out_len = out_len
        self._event = self._k32.CreateEventW(None, True, False, None)
        if not self._event:
            raise OSError("CreateEventW failed")
        self._hid.HidD_SetNumInputBuffers(handle, 64)

    def close(self) -> None:
        if self._event:
            self._k32.CloseHandle(self._event)
            self._event = None
        if self._handle:
            self._k32.CloseHandle(self._handle)
            self._handle = None

    def write_frame(self, frame: bytes) -> None:
        if len(frame) != FRAME_SIZE:
            raise ValueError("frame must be 64 bytes")
        # Collections with no Report ID still take a leading 0x00 on WriteFile
        # when the reported output length is 65.
        if self._out_len == FRAME_SIZE + 1:
            payload = b"\x00" + frame
        elif self._out_len == FRAME_SIZE:
            payload = frame
        else:
            raise OSError(f"unexpected HID output length {self._out_len}")
        self._io(False, payload, 2.0)

    def read_frame(self, timeout_s: float) -> bytes | None:
        raw = self._io(True, None, timeout_s)
        if raw is None:
            return None
        if self._in_len == FRAME_SIZE + 1 and len(raw) >= FRAME_SIZE + 1:
            return raw[1:1 + FRAME_SIZE]
        if len(raw) >= FRAME_SIZE:
            return raw[:FRAME_SIZE]
        return None

    def _io(self, read: bool, payload: bytes | None, timeout_s: float) -> bytes | None:
        if read:
            buf = ctypes.create_string_buffer(self._in_len)
            addr = ctypes.cast(buf, ctypes.c_void_p)
            nbytes = self._in_len
            fn = self._k32.ReadFile
        else:
            assert payload is not None
            buf = ctypes.create_string_buffer(payload)
            addr = ctypes.cast(buf, ctypes.c_void_p)
            nbytes = len(payload)
            fn = self._k32.WriteFile
        ov = _Overlapped()
        ov.hEvent = self._event
        self._k32.ResetEvent(self._event)
        got = wintypes.DWORD(0)
        ok = fn(self._handle, addr, nbytes, ctypes.byref(got), ctypes.byref(ov))
        if not ok:
            err = ctypes.get_last_error()
            if err != _ERROR_IO_PENDING:
                raise OSError(err, "ReadFile" if read else "WriteFile")
            wait_ms = max(1, int(timeout_s * 1000))
            waited = self._k32.WaitForSingleObject(self._event, wait_ms)
            if waited != _WAIT_OBJECT_0:
                self._k32.CancelIoEx(self._handle, ctypes.byref(ov))
                self._k32.WaitForSingleObject(self._event, 200)
                return None
            if not self._k32.GetOverlappedResult(
                self._handle, ctypes.byref(ov), ctypes.byref(got), False,
            ):
                raise OSError(ctypes.get_last_error(), "GetOverlappedResult")
        if read:
            return buf.raw[:got.value]
        if got.value != nbytes:
            raise OSError(f"short HID write {got.value}/{nbytes}")
        return b""


def open_vendor_hid() -> HidDevice:
    _require_windows()
    kernel32, _setup, _hid = _win()
    chosen = None
    for path in _hid_paths():
        handle = _open_handle(path, overlapped=False)
        if not handle or handle == _INVALID_HANDLE:
            continue
        try:
            caps = _caps(handle)
        finally:
            kernel32.CloseHandle(handle)
        if caps is None or caps.UsagePage != USAGE_PAGE_VENDOR:
            continue
        if caps.InputReportByteLength not in (FRAME_SIZE, FRAME_SIZE + 1):
            continue
        if caps.OutputReportByteLength not in (FRAME_SIZE, FRAME_SIZE + 1):
            continue
        chosen = (path, caps.InputReportByteLength, caps.OutputReportByteLength, caps.Usage)
        if caps.Usage == 0x01:
            break
    if chosen is None:
        raise OSError("no Vendor HID device (usage page 0xFF00)")
    path, in_len, out_len, _usage = chosen
    handle = _open_handle(path, overlapped=True)
    if not handle or handle == _INVALID_HANDLE:
        raise OSError(ctypes.get_last_error(), "CreateFileW")
    return HidDevice(handle, in_len, out_len)


class Session:
    """One CLI invocation. Each request uses a fresh host CID.

    The firmware bans a CID when it sends the response, so the next command
    must not reuse it. Events use a device CID (high bit set).
    """

    def __init__(self, dev: HidDevice) -> None:
        self.dev = dev
        self._next_cid = 1
        self.key: bytes | None = None

    def close(self) -> None:
        self.key = None
        self.dev.close()

    def __enter__(self) -> Session:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def _alloc_cid(self) -> int:
        cid = self._next_cid
        self._next_cid += 1
        if self._next_cid >= 0x80000000:
            self._next_cid = 1
        return cid

    def transact(
        self,
        cmd1: int,
        cmd2: int,
        data: bytes = b"",
        *,
        encrypt: bool = False,
        timeout: float = FIRST_REPLY_S,
    ) -> Response:
        cid = self._alloc_cid()
        plain = bytes((cmd1 & 0xFF, cmd2 & 0xFF)) + bytes(data)
        flags = 0
        wire = plain
        if encrypt:
            if self.key is None:
                raise RuntimeError("channel is not open")
            from vhid_chan import seal

            wire = seal(self.key, cid, plain)
            flags = FLAG_ENCRYPTED
        for frame in encode_frames(cid, wire, flags):
            self.dev.write_frame(frame)
        deadline = time.monotonic() + timeout
        rx = FrameRx()
        while True:
            remain = deadline - time.monotonic()
            if remain <= 0:
                raise TimeoutError(f"timed out waiting for {cmd1:02x}/{cmd2:02x}")
            frame = self.dev.read_frame(remain)
            if frame is None:
                raise TimeoutError(f"timed out waiting for {cmd1:02x}/{cmd2:02x}")
            msg = rx.ingest(frame)
            if msg is None:
                continue
            body = msg.data
            if msg.encrypted:
                if self.key is None:
                    continue
                from vhid_chan import open_wire

                body = open_wire(self.key, msg.cid, body)
            if msg.cid == cid:
                if len(body) < 3:
                    raise VhidError(cmd1, cmd2, STATUS_ERR_BAD_PARAM, b"short response")
                resp = Response(body[0], body[1], body[2], body[3:])
                if resp.status != STATUS_OK:
                    raise VhidError(resp.cmd1, resp.cmd2, resp.status, resp.data)
                return resp
            deadline = _note_event(body, deadline)


def _note_event(body: bytes, deadline: float) -> float:
    if len(body) < 2 or body[0] != CMD1_EVT:
        return deadline
    cmd2 = body[1]
    data = body[2:]
    if cmd2 == EVT_AUTH_PROMPT and len(data) >= 3:
        timeout_s = data[2]
        print(f"press the button ({timeout_s}s)", file=sys.stderr, flush=True)
        return max(deadline, time.monotonic() + timeout_s + 1.5)
    if cmd2 == EVT_AUTH_RESULT and len(data) >= 3:
        result = data[2]
        if result == 0x01:
            print("button wait timed out", file=sys.stderr, flush=True)
        elif result == 0x02:
            print("button wait canceled", file=sys.stderr, flush=True)
    return deadline


def open_session() -> Session:
    return Session(open_vendor_hid())
