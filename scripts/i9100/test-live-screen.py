#!/usr/bin/env python3
"""Offline unit tests for Wave 32A-2 live-screen.py (FRM2 RLE16, stitching, coords, HTTP).

Strictly offline: never opens any serial port or device.
"""
import importlib.util
import json
from pathlib import Path
import struct
import threading
import time
import unittest
from urllib.request import Request, urlopen
import zlib

HERE = Path(__file__).resolve().parent


def _load(name, filename):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ls = _load('live_screen', 'live-screen.py')
forensic = _load('forensic_for_ls', 'forensic-session.py')


def rgb888_to_rgb565(r, g, b):
    return ((r & 0xF8) << 8) | ((g & 0xFC) << 3) | (b >> 3)


class MockBandSession:
    """Mock I9CTL1 session serving multi-band FRM2, HID acks, and fault-log."""

    def __init__(self, band_rows=100, delay_s=0.0):
        self.band_rows = band_rows
        self.delay_s = delay_s
        self.verbs = []
        self._in_flight = 0
        self.overlap_detected = False
        self._state_lock = threading.Lock()

    def _make_band(self, scale, y0):
        width = ls.DEVICE_WIDTH // scale
        height = ls.DEVICE_HEIGHT // scale
        rows = min(self.band_rows, height - y0)
        pixels = []
        for row in range(y0, y0 + rows):
            if row % 2 == 0:
                # Solid row -> repeat run
                val = rgb888_to_rgb565((row * 3) & 0xFF, (scale * 40) & 0xFF, 0x80)
                pixels.extend([val] * width)
            else:
                # Gradient row -> literal run
                for x in range(width):
                    pixels.append(rgb888_to_rgb565((x * 2) & 0xFF, (row * 2) & 0xFF, (x ^ row) & 0xFF))
        return ls.pack_frm2_band(width, height, y0, rows, scale, pixels, flags=1)

    def command(self, verb):
        forensic.validate_command(verb, allow_input_test=True)
        with self._state_lock:
            if self._in_flight > 0:
                self.overlap_detected = True
            self._in_flight += 1
            self.verbs.append(verb)
        try:
            if self.delay_s:
                time.sleep(self.delay_s)
            if verb.startswith('frame2'):
                parts = verb.split()
                scale = int(parts[1]) if len(parts) >= 2 else 2
                y0 = int(parts[2], 10) if len(parts) >= 3 else 0
                band = self._make_band(scale, y0)
                return f'OK DATA 00000000 {len(band):08x}', band
            if verb.startswith(('hid-home ', 'hid-power ', 'hid-swipe ')):
                return 'OK input-queued', b''
            if verb == 'fault-log':
                data = b'fault[0]: pc=0x80001234 lr=0x80005678\n'
                return f'OK DATA 00000000 {len(data):08x}', data
            raise AssertionError(f'Unexpected verb: {verb}')
        finally:
            with self._state_lock:
                self._in_flight -= 1


class TestLiveScreen(unittest.TestCase):
    def test_rle16_roundtrip_runs_literals_and_mixed(self):
        # Pure repeat run
        solid = [0xF800] * 300
        enc = ls.encode_rle16(solid)
        self.assertEqual(len(enc), 4)  # 1 header word + 1 value word
        self.assertEqual(ls.decode_rle16(enc, 300), solid)

        # Pure literals
        lits = [i & 0xFFFF for i in range(17)]
        enc_lit = ls.encode_rle16(lits)
        self.assertEqual(ls.decode_rle16(enc_lit, 17), lits)

        # Mixed repeat + literal + repeat
        mixed = [0x001F] * 5 + [0x1234, 0x5678, 0x9ABC] + [0x07E0] * 9 + [0xFFFF]
        enc_mix = ls.encode_rle16(mixed)
        self.assertEqual(ls.decode_rle16(enc_mix, len(mixed)), mixed)

        # RGB565 -> RGB888 bit replication check (R=31->255, G=63->255, B=31->255)
        rgb = ls.decode_rle16_to_rgb(ls.encode_rle16([0xF800, 0x07E0, 0x001F, 0x0000, 0xFFFF]), 5)
        self.assertEqual(
            rgb,
            bytes([255, 0, 0, 0, 255, 0, 0, 0, 255, 0, 0, 0, 255, 255, 255]),
        )

    def test_rle16_and_header_error_checks(self):
        with self.assertRaises(ValueError):
            ls.parse_frm2_header(b'SHORT')
        bad_magic = ls.FRM2_HEADER_STRUCT.pack(b'BAD!', 240, 400, 0, 10, 2, 0, 0)
        with self.assertRaises(ValueError):
            ls.parse_frm2_header(bad_magic)
        odd_payload = ls.FRM2_HEADER_STRUCT.pack(b'FRM2', 240, 400, 0, 10, 2, 0, 3) + b'\x00\x00\x00'
        with self.assertRaises(ValueError):
            ls.parse_frm2_header(odd_payload)
        oob_rows = ls.FRM2_HEADER_STRUCT.pack(b'FRM2', 240, 400, 395, 10, 2, 0, 0)
        with self.assertRaises(ValueError):
            ls.parse_frm2_header(oob_rows)
        # Truncated repeat value
        with self.assertRaises(ValueError):
            ls.decode_rle16(struct.pack('<H', 0x8003), 4)
        # Truncated literal
        with self.assertRaises(ValueError):
            ls.decode_rle16(struct.pack('<HH', 0x0002, 0x1111), 3)
        # Pixel count mismatch (underrun & overrun)
        with self.assertRaises(ValueError):
            ls.decode_rle16(struct.pack('<HH', 0x8001, 0x1111), 3)
        with self.assertRaises(ValueError):
            ls.decode_rle16(struct.pack('<HH', 0x8003, 0x1111), 3)

    def test_multiband_capture_and_png_output(self):
        session = MockBandSession(band_rows=120)
        frame = ls.capture_frame2(session, scale=2)
        self.assertEqual((frame.width, frame.height, frame.scale), (240, 400, 2))
        self.assertEqual(frame.band_count, 4)  # 0..120, 120..240, 240..360, 360..400
        self.assertEqual(session.verbs, ['frame2 2', 'frame2 2 120', 'frame2 2 240', 'frame2 2 360'])
        self.assertEqual(len(frame.rgb), 240 * 400 * 3)
        self.assertEqual(len(frame.rgba()), 240 * 400 * 4)

        # Verify PNG encoding (zero-dependency)
        png = frame.to_png(compress_level=1)
        self.assertTrue(png.startswith(b'\x89PNG\r\n\x1a\n'))
        ihdr_len, ihdr_type = struct.unpack('>I4s', png[8:16])
        self.assertEqual((ihdr_len, ihdr_type), (13, b'IHDR'))
        w, h, bit_depth, color_type = struct.unpack('>IIBB', png[16:26])
        self.assertEqual((w, h, bit_depth, color_type), (240, 400, 8, 2))
        # Locate IDAT and verify decompression size = height * (1 + width * 3)
        idat_pos = png.index(b'IDAT')
        idat_len = struct.unpack('>I', png[idat_pos - 4:idat_pos])[0]
        raw_scanlines = zlib.decompress(png[idat_pos + 4:idat_pos + 4 + idat_len])
        self.assertEqual(len(raw_scanlines), 400 * (1 + 240 * 3))

    def test_multiband_scale1_and_incomplete_rejection(self):
        session = MockBandSession(band_rows=200)
        frame = ls.capture_frame2(session, scale=1)
        self.assertEqual((frame.width, frame.height, frame.scale, frame.band_count), (480, 800, 1, 4))
        self.assertEqual(session.verbs, ['frame2 1', 'frame2 1 200', 'frame2 1 400', 'frame2 1 600'])

        # Missing rows must raise ValueError
        b0 = ls.pack_frm2_band(240, 400, 0, 100, 2, [0x0000] * (240 * 100))
        with self.assertRaises(ValueError):
            ls.assemble_frame2_bands([b0])

    def test_coordinate_mapping_and_hid_formatting(self):
        # 2x canvas (240x400) -> 480x800 physical
        self.assertEqual(ls.map_canvas_to_device(0, 0, 240, 400), (0, 0))
        self.assertEqual(ls.map_canvas_to_device(120, 200, 240, 400), (240, 400))
        self.assertEqual(ls.map_canvas_to_device(240, 400, 240, 400), (479, 799))
        self.assertEqual(ls.map_canvas_to_device(-10, -5, 240, 400), (0, 0))

        # 1x canvas (480x800) -> 1:1
        self.assertEqual(ls.map_canvas_to_device(479, 799, 480, 800), (479, 799))
        # Arbitrary CSS viewport (360x600) -> 480x800
        self.assertEqual(ls.map_canvas_to_device(180, 300, 360, 600), (240, 400))
        with self.assertRaises(ValueError):
            ls.map_canvas_to_device(10, 10, 0, 400)

        # HID verbs match forensic-session.py validate_command
        self.assertEqual(ls.format_hid_key('home'), 'hid-home 80')
        self.assertEqual(ls.format_hid_key('power'), 'hid-power 80')
        swipe = ls.format_hid_swipe(240, 400, 479, 799, 50)  # ms clamped to 80 (0x50)
        self.assertEqual(swipe, 'hid-swipe f0 190 1df 31f 50')
        for verb in (ls.format_hid_key('home'), ls.format_hid_key('power'), swipe):
            self.assertIsNone(forensic.validate_command(verb, allow_input_test=True))

    def test_controller_lock_serializes_concurrent_frame_and_hid(self):
        session = MockBandSession(band_rows=200, delay_s=0.005)
        ctrl = ls.LiveScreenController(session, serial_label='COM12')
        errors = []

        def worker_frame():
            try:
                ctrl.capture_frame(scale=2)
            except BaseException as exc:
                errors.append(exc)

        def worker_hid():
            try:
                ctrl.send_key('home')
                ctrl.send_swipe(100, 200, 300, 400, 200)
                ctrl.fetch_fault_log()
            except BaseException as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker_frame) for _ in range(2)] + [
            threading.Thread(target=worker_hid) for _ in range(2)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertFalse(session.overlap_detected)
        self.assertEqual(ctrl.frames_captured, 2)

    def test_http_server_endpoints_offline(self):
        session = MockBandSession(band_rows=200)
        ctrl = ls.LiveScreenController(session, serial_label='COM12')
        server = ls.create_http_server(ctrl, host='127.0.0.1', port=0, default_scale=2)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f'http://127.0.0.1:{port}'
        try:
            with urlopen(f'{base}/') as resp:
                html = resp.read().decode('utf-8')
                self.assertEqual(resp.status, 200)
                self.assertIn('Scale 1x', html)
                self.assertIn('hid-home 80', html)
                self.assertIn('hid-power 80', html)
                self.assertIn('Fault Log', html)

            with urlopen(f'{base}/api/frame?scale=2&format=rgba') as resp:
                rgba = resp.read()
                self.assertEqual(resp.status, 200)
                self.assertEqual(resp.headers['X-Frame-Width'], '240')
                self.assertEqual(resp.headers['X-Frame-Height'], '400')
                self.assertEqual(len(rgba), 240 * 400 * 4)

            with urlopen(f'{base}/api/frame?scale=2&format=png') as resp:
                png = resp.read()
                self.assertEqual(resp.status, 200)
                self.assertTrue(png.startswith(b'\x89PNG\r\n\x1a\n'))

            req_swipe = Request(
                f'{base}/api/swipe',
                data=json.dumps(dict(cx0=120, cy0=200, cx1=180, cy1=300, cw=240, ch=400, ms=200)).encode(),
                headers={'Content-Type': 'application/json'},
                method='POST',
            )
            with urlopen(req_swipe) as resp:
                res = json.loads(resp.read().decode())
                self.assertTrue(res['ok'])
                self.assertEqual(res['verb'], 'hid-swipe f0 190 168 258 c8')

            req_key = Request(
                f'{base}/api/key',
                data=json.dumps(dict(key='power', ms=128)).encode(),
                headers={'Content-Type': 'application/json'},
                method='POST',
            )
            with urlopen(req_key) as resp:
                res = json.loads(resp.read().decode())
                self.assertTrue(res['ok'])
                self.assertEqual(res['verb'], 'hid-power 80')

            with urlopen(f'{base}/api/fault-log') as resp:
                res = json.loads(resp.read().decode())
                self.assertTrue(res['ok'])
                self.assertIn('fault[0]', res['text'])

            with urlopen(f'{base}/api/status') as resp:
                res = json.loads(resp.read().decode())
                self.assertTrue(res['ok'])
                self.assertEqual(res['frames_captured'], 2)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


if __name__ == '__main__':
    unittest.main()
