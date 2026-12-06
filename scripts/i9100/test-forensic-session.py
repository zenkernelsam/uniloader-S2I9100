#!/usr/bin/env python3
"""Offline framing/one-attempt regression; no imports open devices."""
import importlib.util
import io
from pathlib import Path
import unittest
from unittest.mock import Mock

spec=importlib.util.spec_from_file_location('forensic',Path(__file__).with_name('forensic-session.py'))
f=importlib.util.module_from_spec(spec);spec.loader.exec_module(f)
TAG='a6b766259c1f31fa'


class Tests(unittest.TestCase):
    def test_input_ack_scope_sequence_and_data_rejection(self):
        for verb in ('hid-home c8','hid-swipe 82 2ee 17c 2ee 190'):
            with self.assertRaises(ValueError):f.validate_command(verb)
            r=f.Receiver(TAG,allow_input_test=True);r.start(17,verb)
            r.feed(b'I9CTL1 00000010 OK input-queued\n');self.assertFalse(r.complete)
            r.feed(b'I9CTL1 00000011 OK input-queued\n');self.assertTrue(r.complete)
            for wrong in (b'OK control=1',b'OK DATA 00000000 00000000'):
                r=f.Receiver(TAG,allow_input_test=True);r.start(17,verb)
                with self.assertRaises(f.ProtocolError):r.feed(b'I9CTL1 00000011 '+wrong+b'\n')

    def test_input_needs_identity_and_is_not_resent(self):
        class T:
            def __init__(self):
                self.writes=[];self.pending=[b'I9CTL1 READY control=1\nI9CTL1 BUILD '+TAG.encode()+b'\n']
            def ticks(self):return 240000000
            def write(self,data):
                self.writes.append(data);seq=data.split()[1]
                answer=b'OK control=1' if b' ping\n' in data else b'OK input-queued'
                self.pending.append(b'I9CTL1 '+seq+b' '+answer+b'\n')
            def read(self):return self.pending.pop(0)
        t=T();s=f.Session(t,TAG,lambda *a,**k:None,io.BytesIO(),sleep=lambda _:None,allow_input_test=True)
        with self.assertRaises(f.ProtocolError):s.command('hid-home c8')
        self.assertEqual(t.writes,[]);s.handshake();s.command('hid-home c8')
        self.assertEqual([w.split()[2] for w in t.writes],[b'ping',b'hid-home'])

    def test_identity_fragmentation(self):
        data=b'log\r\n\nI9CTL1 READY control=1\nI9CTL1 BUILD '+TAG.encode()+b'\n'
        for n in (1,2,7,13,4096):
            r=f.Receiver(TAG)
            for i in range(0,len(data),n):r.feed(data[i:i+n])
            self.assertTrue(r.ready and r.tag_seen)

    def test_wrong_identity_rejects(self):
        r=f.Receiver(TAG)
        with self.assertRaises(f.ProtocolError):r.feed(b'I9CTL1 BUILD 0000000000000000\n')
        with self.assertRaises(f.ProtocolError):r.feed(b'I9CTL1 READY control=0\n')

    def test_exact_binary_payload_and_tail(self):
        payload=bytes(range(256))*128
        for n in (1,3,511,4096):
            r=f.Receiver(TAG);r.start(3,'read-memory 43e00000 8000')
            data=b'noise\nI9CTL1 00000002 ERR stale\nI9CTL1 00000003 OK DATA 43e00000 00008000\n'+payload+b'console tail\n'
            for i in range(0,len(data),n):r.feed(data[i:i+n])
            self.assertTrue(r.complete);self.assertEqual(bytes(r.payload),payload)

    def test_payload_text_cannot_inject_identity(self):
        payload=b'\nI9CTL1 BUILD 0000000000000000\nI9CTL1 00000005 ERR sequence\n'
        r=f.Receiver(TAG);r.start(5,'threads')
        r.feed(f'I9CTL1 00000005 OK DATA 00000000 {len(payload):08x}\n'.encode()+payload)
        self.assertTrue(r.complete);self.assertEqual(bytes(r.payload),payload)

    def test_fault_log_readonly_verb_accepted(self):
        self.assertIsNone(f.validate_command('fault-log'))
        for bad in ('fault-log extra', 'fault-log\nping'):
            with self.assertRaises(ValueError):f.validate_command(bad)
        payload=b'fault-entry-0\nfault-entry-1\n'
        r=f.Receiver(TAG);r.start(6,'fault-log')
        r.feed(f'I9CTL1 00000006 OK DATA 00000000 {len(payload):08x}\n'.encode()+payload)
        self.assertTrue(r.complete);self.assertEqual(bytes(r.payload),payload)

    def test_wave32a_frame2_stackshot_ipc_wait_verbs(self):
        valid = (
            'frame2', 'frame2 1', 'frame2 2', 'frame2 4',
            'frame2 1 0', 'frame2 1 799', 'frame2 2 160', 'frame2 2 31f',
            'stackshot', 'stackshot SpringBoard', 'stackshot backboardd-1.0',
            'ipc-wait', 'ipc-wait mediaserverd', 'ipc-wait com.apple.UI',
        )
        for verb in valid:
            with self.subTest(valid=verb):
                self.assertIsNone(f.validate_command(verb))
        invalid = (
            'frame2 0', 'frame2 3', 'frame2 8', 'frame2 1 800', 'frame2 2 ffff',
            'frame2 1 0 extra', 'frame2\nping', 'frame2-extra',
            'stackshot a b', 'stackshot\nping', 'stackshot ' + 'a' * 33,
            'ipc-wait a b', 'ipc-wait\nping', 'ipc-wait ' + 'b' * 33,
        )
        for verb in invalid:
            with self.subTest(invalid=verb):
                with self.assertRaises(ValueError):
                    f.validate_command(verb)
        for seq, verb, payload in (
            (20, 'frame2 2 160', b'FRM2' + b'\x00' * 24),
            (21, 'stackshot SpringBoard', b'thread 0x1 pc=0x80001000\n'),
            (22, 'ipc-wait backboardd', b'port 0x1003 waitq=0x8100\n'),
        ):
            r = f.Receiver(TAG)
            r.start(seq, verb)
            r.feed(f'I9CTL1 {seq:08x} OK DATA 00000000 {len(payload):08x}\n'.encode() + payload)
            self.assertTrue(r.complete)
            self.assertEqual(bytes(r.payload), payload)

    def test_data_bounds_and_request_match(self):
        for header in ('43e00000 00008001','43e00001 00000004','43e00000 00000008'):
            r=f.Receiver(TAG);r.start(9,'read-memory 43e00000 4')
            with self.assertRaises(f.ProtocolError):r.feed(f'I9CTL1 00000009 OK DATA {header}\n'.encode())

    def test_truncated_data_stays_incomplete(self):
        r=f.Receiver(TAG);r.start(1,'ports backboardd')
        r.feed(b'I9CTL1 00000001 OK DATA 00000000 00000008\nabc')
        self.assertFalse(r.complete);self.assertEqual(r.remaining,5)

    def test_overlong_log_resynchronizes(self):
        r=f.Receiver(TAG);r.start(1,'root-status')
        r.feed(b'x'*5000+b'\nI9CTL1 00000001 OK root=MEDIA_FOUND\n')
        self.assertTrue(r.complete);self.assertLessEqual(len(r.line),255)

    def test_no_write_or_reboot_verbs(self):
        for verb in ('reboot','reboot-download','write-memory 43e00000 4','read-memory 3fffffff 4','read-memory 7fffffff 2','read-memory 43e00000 8001','threads\nreboot'):
            with self.assertRaises(ValueError):f.validate_command(verb)

    def test_dram_end_and_old_kernel_transport_guard(self):
        self.assertEqual(f.validate_command('read-memory 7fdfffff 1'), (0x7FDFFFFF, 1))
        transport = Mock()
        session = f.Session(transport, TAG, lambda *a, **k: None, io.BytesIO())
        for verb in ('read-memory 7fdfffff 2', 'read-memory 7fe00000 1',
                     'read-memory 7ffe0300 80'):
            with self.subTest(verb=verb), self.assertRaises(ValueError):
                session.command(verb)
        transport.write.assert_not_called()

    def test_explicit_download_reboot_is_narrow_and_exact(self):
        self.assertIsNone(f.validate_command('reboot-download', True))
        for verb in ('reboot', 'reboot-download extra', 'write-memory 43e00000 4', 'reboot-download\nping'):
            with self.assertRaises(ValueError):f.validate_command(verb, True)
        r=f.Receiver(TAG, True);r.start(10, 'reboot-download')
        r.feed(b'I9CTL1 00000009 OK reboot-download\n')
        self.assertFalse(r.complete)
        r.feed(b'I9CTL1 0000000a OK reboot-download\n')
        self.assertTrue(r.complete)
        r=f.Receiver(TAG, True);r.start(11, 'reboot-download')
        with self.assertRaises(f.ProtocolError):r.feed(b'I9CTL1 0000000b OK control=1\n')
        r=f.Receiver(TAG, True);r.start(12, 'reboot-download')
        with self.assertRaises(f.ProtocolError):r.feed(b'I9CTL1 0000000c OK DATA 00000000 00000000\n')

    def test_ping_then_reboot_shares_transport_and_never_retries(self):
        class T:
            def __init__(self):
                self.writes=[];self.pending=[b'I9CTL1 READY control=1\nI9CTL1 BUILD '+TAG.encode()+b'\n']
            def ticks(self):return 240000000
            def write(self,data):
                self.writes.append(data);seq=data.split()[1]
                answer=b'OK reboot-download' if b'reboot-download' in data else b'OK control=1'
                self.pending.append(b'I9CTL1 '+seq+b' '+answer+b'\n')
            def read(self):return self.pending.pop(0)
        t=T();s=f.Session(t,TAG,lambda *a,**k:None,io.BytesIO(),sleep=lambda _:None,
                         allow_reboot_download=True)
        with self.assertRaises(f.ProtocolError):s.command('reboot-download')
        self.assertEqual(t.writes,[])
        s.handshake();s.command('reboot-download')
        self.assertIs(s.transport,t)
        self.assertEqual([w.split()[2] for w in t.writes],[b'ping',b'reboot-download'])
        with self.assertRaises(f.ProtocolError):s.command('ping')
        self.assertEqual(len(t.writes),2)

    def test_error_is_terminal(self):
        for error in ('sequence','busy','disabled'):
            r=f.Receiver(TAG);r.start(1,'threads')
            with self.assertRaises(f.ProtocolError):r.feed(f'I9CTL1 00000001 ERR {error}\n'.encode())

    def test_one_attempt_and_tick_sequence(self):
        class T:
            def __init__(self):self.writes=[];self.pending=[]
            def ticks(self):return 240000000
            def write(self,data):
                self.writes.append(data);seq=data.split()[1]
                self.pending.append(b'I9CTL1 '+seq+b' OK control=1\n')
            def read(self):return self.pending.pop(0)
        t=T();s=f.Session(t,TAG,lambda *a,**k:None,io.BytesIO(),sleep=lambda _:None)
        s.command('ping');s.command('status')
        self.assertEqual(len(t.writes),2)
        self.assertEqual(t.writes[0].split()[1],b'0e4e1c00')
        self.assertEqual(int(t.writes[1].split()[1],16),240000001)

    def test_timeout_never_resends(self):
        class T:
            writes=[]
            def ticks(self):return 1000
            def write(self,data):self.writes.append(data)
            def read(self):return b''
        now=iter([0,1,2,3,4]);t=T()
        s=f.Session(t,TAG,lambda *a,**k:None,io.BytesIO(),timeout=2,clock=lambda:next(now),sleep=lambda _:None)
        with self.assertRaises(TimeoutError):s.command('threads')
        self.assertEqual(len(t.writes),1)

    def test_pnp_device_interface_path_and_com_fallback(self):
        pnp_c23 = r'\\?\USB#VID_0525&PID_A4A7#S2I9100-C23#{86e0d1e0-8089-11d0-9ce4-08003e301f73}'
        self.assertEqual(f.pnp_interface_path_from_serial('S2I9100-C23'), pnp_c23)
        self.assertEqual(f.resolve_serial_device_path('COM17', instance=r'USB\VID_0525&PID_A4A7\S2I9100-C23'), pnp_c23)
        self.assertEqual(f.resolve_serial_device_path('COM17', serial='S2I9100-C23'), pnp_c23)
        self.assertEqual(f.resolve_serial_device_path(pnp_c23), pnp_c23)
        self.assertEqual(f.resolve_serial_device_path(r'USB\VID_0525&PID_A4A7\S2I9100-C23'), pnp_c23)
        self.assertEqual(f.resolve_serial_device_path(dict(port='COM17', instance=r'USB\VID_0525&PID_A4A7\S2I9100-C23')), pnp_c23)
        self.assertEqual(f.resolve_serial_device_path('COM17'), r'\\.\COM17')
        for bad in ('', 'LPT1', r'\\.\COM17', 'COM17;bad'):
            with self.assertRaises(ValueError):
                f.resolve_serial_device_path(bad)
        for bad_serial in ('', 'bad\\serial', 'bad#serial', 'bad serial'):
            with self.assertRaises(ValueError):
                f.pnp_interface_path_from_serial(bad_serial)


if __name__=='__main__':unittest.main()
