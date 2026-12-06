#!/usr/bin/env python3
"""One CDC handle, one attempt per command, exact bounded DATA framing.

Uses rawcom's mutex, DTR handshake and GetTickCount64 sequence source. Output
stays in this repository's out directory. Importing this module opens no device.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import time

REPO = Path(__file__).resolve().parents[2]
MAX_DATA = 32768
# i9100_defconfig passes 0x3fe00000 bytes to XNU at 0x40000000.
DRAM_START = 0x40000000
DRAM_END = 0x7FE00000
COMPORT_INTERFACE_GUID = '{86e0d1e0-8089-11d0-9ce4-08003e301f73}'
_PNP_INTERFACE_RE = re.compile(r'^\\\\\?\\[^\\]+#\{[0-9a-fA-F-]{36}\}$')
_USB_INSTANCE_RE = re.compile(r'^USB\\VID_([0-9a-fA-F]{4})&PID_([0-9a-fA-F]{4})\\([^\\]+)$', re.IGNORECASE)
_COM_PORT_RE = re.compile(r'^COM[0-9]+$', re.IGNORECASE)
_SERIAL_RE = re.compile(r'^[A-Za-z0-9_.-]+$')


def pnp_interface_path_from_serial(serial, vid='0525', pid='A4A7'):
    if not isinstance(serial, str) or not _SERIAL_RE.fullmatch(serial):
        raise ValueError('Valid USB serial number required')
    if not re.fullmatch(r'[0-9a-fA-F]{4}', vid) or not re.fullmatch(r'[0-9a-fA-F]{4}', pid):
        raise ValueError('Valid 4-hex USB VID/PID required')
    return f'\\\\?\\USB#VID_{vid.upper()}&PID_{pid.upper()}#{serial}#{COMPORT_INTERFACE_GUID}'


def resolve_serial_device_path(target, instance=None, serial=None):
    """Resolve a Windows serial opener target, preferring PnP Device Interface Path.

    Opening by PnP Device Interface Path (\\\\?\\USB#VID_...#SERIAL#{guid})
    bypasses legacy \\\\.\\COMx symlink alias collisions while keeping direct
    COMx strings supported for backward compatibility.
    """
    if isinstance(target, dict):
        if target.get('device_path'):
            return resolve_serial_device_path(target['device_path'])
        if target.get('instance'):
            return resolve_serial_device_path(target['instance'])
        target = target.get('port', '')
    if isinstance(target, str) and _PNP_INTERFACE_RE.fullmatch(target):
        return target
    for candidate in (instance, target):
        if isinstance(candidate, str):
            match = _USB_INSTANCE_RE.fullmatch(candidate)
            if match:
                return pnp_interface_path_from_serial(match.group(3), match.group(1), match.group(2))
    if serial:
        return pnp_interface_path_from_serial(serial)
    if isinstance(target, str) and _COM_PORT_RE.fullmatch(target):
        return '\\\\.\\' + target.upper()
    raise ValueError('Windows COM port or PnP device interface path required')


class ProtocolError(RuntimeError):
    pass


def validate_command(verb, allow_reboot_download=False, allow_panic_test=False, allow_input_test=False, allow_poweroff_charge=False):
    if verb=='poweroff-charge' and allow_poweroff_charge:
        return None
    if verb == 'reboot-download' and allow_reboot_download:
        return None
    if verb == 'panic-test' and allow_panic_test:
        return None
    if verb in ('ping', 'status', 'root-status', 'panic-status', 'panic-log', 'fault-log'):
        return None
    if allow_input_test:
        match = re.fullmatch(r'hid-(?:home|power) ([0-9a-f]{1,4})', verb)
        if match and 80<=int(match.group(1),16)<=1500:
            return None
        match = re.fullmatch(r'hid-swipe ([0-9a-f]{1,4}) ([0-9a-f]{1,4}) ([0-9a-f]{1,4}) ([0-9a-f]{1,4}) ([0-9a-f]{1,4})', verb)
        if match:
            x0,y0,x1,y1,ms = (int(value,16) for value in match.groups())
            if x0<480 and x1<480 and y0<800 and y1<800 and 80<=ms<=1500:
                return None
    if re.fullmatch(r'(threads|ports|stackshot|ipc-wait)( [A-Za-z0-9_.-]{1,32})?', verb):
        return None
    match = re.fullmatch(r'frame2(?: ([124])(?: ([0-9a-fA-F]{1,4}))?)?', verb)
    if match:
        y0_str = match.group(2)
        if y0_str is None:
            return None
        if (y0_str.isdigit() and int(y0_str, 10) < 800) or int(y0_str, 16) < 800:
            return None
    match = re.fullmatch(r'read-memory ([0-9a-fA-F]{8}) ([0-9a-fA-F]{1,8})', verb)
    if match:
        addr, size = (int(x, 16) for x in match.groups())
        if DRAM_START <= addr < DRAM_END and 0 < size <= min(MAX_DATA, DRAM_END - addr):
            return addr, size
    raise ValueError('Only status/log queries, threads/ports/stackshot/ipc-wait, frame2, or bounded DRAM reads are accepted')


class Receiver:
    """Framing policy; payload bytes never pass through the text-line parser."""
    def __init__(self, expected_tag, allow_reboot_download=False, allow_panic_test=False, allow_input_test=False, allow_poweroff_charge=False):
        if not re.fullmatch(r'[0-9a-f]{16}', expected_tag):
            raise ValueError('Expected a 16-hex kernel build tag')
        self.expected_tag = expected_tag
        self.allow_reboot_download = bool(allow_reboot_download)
        self.allow_panic_test = bool(allow_panic_test)
        self.allow_input_test = bool(allow_input_test)
        self.allow_poweroff_charge = bool(allow_poweroff_charge)
        self.ready = self.tag_seen = False
        self.line = bytearray()
        self.drop = False
        self.seq = None
        self.verb = None
        self.reply = None
        self.payload = bytearray()
        self.remaining = 0
        self.complete = False

    def start(self, seq, verb):
        validate_command(verb, self.allow_reboot_download, self.allow_panic_test, self.allow_input_test,self.allow_poweroff_charge)
        if not 0 < seq <= 0xffffffff:
            raise ValueError('Invalid sequence')
        self.seq, self.verb = seq, verb
        self.reply = None
        self.payload.clear()
        self.remaining = 0
        self.complete = False
        return f'I9CTL1 {seq:08x} {verb}\n'.encode('ascii')

    def _line(self, raw):
        if raw == b'I9CTL1 READY control=0':
            raise ProtocolError('Kernel maintenance is disabled')
        if raw == b'I9CTL1 READY control=1':
            self.ready = True
            return
        if raw.startswith(b'I9CTL1 BUILD '):
            tag = raw[13:].decode('ascii', 'strict')
            if tag != self.expected_tag:
                raise ProtocolError(f'Wrong build tag: {tag}')
            self.tag_seen = True
            return
        if self.seq is None or self.complete:
            return
        prefix = f'I9CTL1 {self.seq:08x} '.encode('ascii')
        if not raw.startswith(prefix):
            return
        answer = raw[len(prefix):].decode('ascii', 'strict')
        if answer.startswith('ERR '):
            raise ProtocolError(answer)
        self.reply = answer
        data = re.fullmatch(r'OK DATA ([0-9a-f]{8}) ([0-9a-f]{8})', answer)
        if data:
            addr, size = (int(x, 16) for x in data.groups())
            if size > MAX_DATA:
                raise ProtocolError('DATA length exceeds staging buffer')
            requested = validate_command(self.verb, self.allow_reboot_download, self.allow_panic_test, self.allow_input_test,self.allow_poweroff_charge)
            if requested is not None and (addr, size) != requested:
                raise ProtocolError('DATA address/length does not match request')
            if self.verb == 'panic-log' and (addr != 0 or not 64 <= size <= 64+28672):
                raise ProtocolError('Invalid panic-log DATA envelope')
            if self.verb in ('ping', 'status', 'root-status', 'reboot-download', 'panic-status', 'panic-test') or self.verb.startswith(('hid-home ','hid-power ','hid-swipe ')):
                raise ProtocolError('Unexpected DATA for scalar query')
            self.remaining = size
            self.complete = size == 0
        elif self.verb in ('ping', 'status') and answer == 'OK control=1':
            self.complete = True
        elif self.verb == 'root-status' and answer in ('OK root=BOOTING', 'OK root=WAIT_ROOT', 'OK root=NO_ROOT', 'OK root=MEDIA_FOUND'):
            self.complete = True
        elif self.verb == 'reboot-download' and answer == 'OK reboot-download':
            self.complete = True
        elif self.verb=='poweroff-charge' and self.allow_poweroff_charge and answer=='OK poweroff-charge':
            self.complete=True
        elif self.verb == 'panic-test' and answer == 'OK panic-test':
            self.complete = True
        elif self.allow_input_test and self.verb.startswith(('hid-home ','hid-power ','hid-swipe ')) and answer == 'OK input-queued':
            self.complete = True
        elif self.verb == 'panic-status' and re.fullmatch(r'OK panic=[01] seconds=[0-9a-f]{8}', answer):
            mode, seconds = int(answer[9]), int(answer[19:], 16)
            if seconds > 180 or (mode == 0 and seconds != 0):
                raise ProtocolError('Invalid panic countdown')
            self.complete = True
        else:
            raise ProtocolError(f'Unexpected reply: {answer}')

    def feed(self, chunk):
        pos = 0
        while pos < len(chunk):
            if self.remaining:
                take = min(self.remaining, len(chunk) - pos)
                self.payload.extend(chunk[pos:pos + take])
                self.remaining -= take
                pos += take
                if not self.remaining:
                    self.complete = True
                continue
            char = chunk[pos]
            pos += 1
            if char == 10:
                raw = bytes(self.line).rstrip(b'\r')
                self.line.clear()
                drop, self.drop = self.drop, False
                if not drop:
                    self._line(raw)
            elif len(self.line) == 255 or (char != 13 and not 32 <= char < 127):
                self.drop = True
            elif not self.drop:
                self.line.append(char)


class Session:
    def __init__(self, transport, expected_tag, record, capture, timeout=15, clock=time.monotonic, sleep=time.sleep,
                 allow_reboot_download=False, allow_panic_test=False, allow_input_test=False, allow_poweroff_charge=False):
        self.transport = transport
        self.receiver = Receiver(expected_tag, allow_reboot_download, allow_panic_test, allow_input_test,allow_poweroff_charge)
        self.record, self.capture, self.timeout = record, capture, timeout
        self.clock, self.sleep = clock, sleep
        self.seq = 0
        self.reboot_requested = False

    def _wait(self, predicate, label):
        deadline = self.clock() + self.timeout
        while not predicate():
            if self.clock() >= deadline:
                raise TimeoutError(f'{label} timed out; no retry')
            chunk = self.transport.read()
            if chunk:
                self.capture.write(chunk)
                self.capture.flush()
                self.receiver.feed(chunk)

    def handshake(self):
        self._wait(lambda: self.receiver.ready and self.receiver.tag_seen, 'READY/BUILD')
        self.record('IDENTITY_OK', tag=self.receiver.expected_tag)
        self.command('ping')

    def command(self, verb):
        if self.reboot_requested:
            raise ProtocolError('Terminal action already requested on this handle; no further command')
        if (verb in ('reboot-download', 'panic-test','poweroff-charge') or verb.startswith(('hid-swipe ','hid-home ','hid-power '))) and not (self.receiver.ready and self.receiver.tag_seen):
            raise ProtocolError('State-changing command needs the verified READY/BUILD handshake')
        validate_command(verb, self.receiver.allow_reboot_download, self.receiver.allow_panic_test, self.receiver.allow_input_test,self.receiver.allow_poweroff_charge)
        # A host ReadFile completion can precede the kernel's next 10ms poll
        # that clears uctl_flight. Allow that completion before another write.
        self.sleep(0.075)
        self.seq = max(self.seq + 1, self.transport.ticks() & 0xffffffff)
        if not 0 < self.seq < 0xffffffff:
            raise ProtocolError('Sequence source wrapped; stop this session')
        wire = self.receiver.start(self.seq, verb)
        if verb in ('reboot-download', 'panic-test','poweroff-charge'):
            self.reboot_requested = True
        self.record('SEND', sequence=self.seq, command=verb, bytes=len(wire))
        self.transport.write(wire)
        self._wait(lambda: self.receiver.complete, verb)
        payload = bytes(self.receiver.payload)
        self.record('REPLY', sequence=self.seq, command=verb, reply=self.receiver.reply,
                    bytes=len(payload), sha256=hashlib.sha256(payload).hexdigest())
        return self.receiver.reply, payload


class WinTransport:
    SUPPORTS_PNP_INSTANCE = True

    def __init__(self, port, record, instance=None, serial=None):
        if os.name != 'nt':
            raise ValueError('Windows COM port or PnP device interface path required')
        device_path = resolve_serial_device_path(port, instance=instance, serial=serial)
        port_label = port.get('port', device_path) if isinstance(port, dict) else port
        self.device_path = device_path
        import ctypes
        from ctypes import wintypes as W
        self.c, self.W = ctypes, W
        self.k = ctypes.WinDLL('kernel32', use_last_error=True)
        k = self.k
        k.CreateFileW.argtypes = [W.LPCWSTR, W.DWORD, W.DWORD, ctypes.c_void_p, W.DWORD, W.DWORD, W.HANDLE]
        k.CreateFileW.restype = W.HANDLE
        k.CreateMutexW.argtypes = [ctypes.c_void_p, W.BOOL, W.LPCWSTR]
        k.CreateMutexW.restype = W.HANDLE
        k.CloseHandle.argtypes = [W.HANDLE]
        k.SetCommTimeouts.argtypes = [W.HANDLE, ctypes.c_void_p]
        k.EscapeCommFunction.argtypes = [W.HANDLE, W.DWORD]
        k.GetTickCount64.restype = ctypes.c_ulonglong
        k.ReadFile.argtypes = [W.HANDLE, ctypes.c_void_p, W.DWORD, ctypes.POINTER(W.DWORD), ctypes.c_void_p]
        k.WriteFile.argtypes = k.ReadFile.argtypes
        self.lock = k.CreateMutexW(None, True, 'Local\\I9100OneShotRawReader')
        self.h = None
        if not self.lock or ctypes.get_last_error() == 183:
            if self.lock:
                k.CloseHandle(self.lock)
            self.lock = None
            raise RuntimeError('Another rawcom/forensic opener exists')
        try:
            record('OPEN_BEGIN', port=port_label, device_path=device_path)
            self.h = k.CreateFileW(device_path, 0xc0000000, 0, None, 3, 0, None)
            if self.h == ctypes.c_void_p(-1).value:
                self.h = None
                raise ctypes.WinError(ctypes.get_last_error())
            record('OPEN_OK', port=port_label, device_path=device_path)
            class Timeouts(ctypes.Structure):
                _fields_ = [('interval', W.DWORD), ('multiplier', W.DWORD), ('constant', W.DWORD),
                            ('write_multiplier', W.DWORD), ('write_constant', W.DWORD)]
            t = Timeouts(0, 0, 250, 0, 1000)
            if not k.SetCommTimeouts(self.h, ctypes.byref(t)):
                raise ctypes.WinError(ctypes.get_last_error())
            record('DTR_BEGIN')
            if not k.EscapeCommFunction(self.h, 5):
                raise ctypes.WinError(ctypes.get_last_error())
            record('DTR_OK')
        except BaseException:
            self.close()
            raise

    def ticks(self):
        return self.k.GetTickCount64()

    def read(self):
        buf = self.c.create_string_buffer(4096)
        count = self.W.DWORD()
        if not self.k.ReadFile(self.h, buf, len(buf), self.c.byref(count), None):
            raise self.c.WinError(self.c.get_last_error())
        return buf.raw[:count.value]

    def write(self, data):
        buf = self.c.create_string_buffer(data)
        count = self.W.DWORD()
        if not self.k.WriteFile(self.h, buf, len(data), self.c.byref(count), None) or count.value != len(data):
            raise RuntimeError(f'WriteFile failed/partial ({count.value}/{len(data)}), error {self.c.get_last_error()}; no retry')

    def close(self):
        if self.h is not None:
            self.k.CloseHandle(self.h)
            self.h = None
        if self.lock is not None:
            self.k.CloseHandle(self.lock)
            self.lock = None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--expect', required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--timeout', type=int, choices=range(5, 61), default=20)
    parser.add_argument('--command', action='append', required=True)
    parser.add_argument('--reboot-download', action='store_true',
                        help='After the queries, send one download reboot on the same validated handle')
    args = parser.parse_args()
    for verb in args.command:
        validate_command(verb)
    if args.reboot_download:
        args.command.append('reboot-download')
    Receiver(args.expect)
    output = args.output.resolve()
    if not output.is_relative_to(REPO / 'out') or output.exists():
        parser.error('Use a new output directory within this repository out')
    spec = importlib.util.spec_from_file_location('odin', Path(__file__).with_name('odin-loop.py'))
    odin = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(odin)
    with odin.host_lock():
        device = odin.cdc(odin.Host().inventory())
        if device is None:
            raise RuntimeError('Expected a healthy i9100 CDC device')
        profile_path = REPO / 'out/automation/inventory-20261108-recovery-download.json'
        profile = json.loads(profile_path.read_text())
        if odin.normalize_location(device['location']) != profile['location']:
            raise RuntimeError('Device moved away from the approved USB port')
        output.mkdir(parents=True)
        transport = None
        with (output / 'events.jsonl').open('x', encoding='utf-8') as events, (output / 'received.bin').open('xb') as capture:
            def record(phase, **fields):
                row = dict(time=datetime.now(timezone.utc).isoformat(), phase=phase, **fields)
                events.write(json.dumps(row) + '\n')
                events.flush()
                print(json.dumps(row), flush=True)
            record('BEGIN', pid=os.getpid(), device=device, expected_tag=args.expect)
            try:
                transport = WinTransport(device['port'], record, instance=device.get('instance'))
                session = Session(transport, args.expect, record, capture, args.timeout,
                                  allow_reboot_download=args.reboot_download)
                session.handshake()
                for number, verb in enumerate(args.command, 1):
                    answer, payload = session.command(verb)
                    label = re.sub('[^a-zA-Z0-9_.-]+', '-', verb)
                    (output / f'{number:02}-{label}.data').write_bytes(payload)
                    (output / f'{number:02}-{label}.json').write_text(json.dumps(dict(command=verb,reply=answer,bytes=len(payload)), indent=2)+'\n')
                record('DONE')
            except BaseException as exc:
                if 'session' in locals() and session.receiver.payload:
                    (output / 'incomplete-data.partial').write_bytes(session.receiver.payload)
                record('STOP', error=str(exc), retry=False)
                raise
            finally:
                if transport is not None:
                    transport.close()
                record('CLOSED')


if __name__ == '__main__':
    main()
