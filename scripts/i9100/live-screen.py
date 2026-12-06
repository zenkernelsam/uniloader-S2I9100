#!/usr/bin/env python3
"""Wave 32A-2: FRM2 RLE16 decoder + zero-dependency browser live screen & mouse control.

Reuses one verified I9CTL1 serial handle (COM12 or PnP device interface path)
with a thread lock serializing frame2, hid-*, and fault-log commands.
Importing this module opens no serial device.
"""
import argparse
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import io
import json
from pathlib import Path
import struct
import threading
import time
from urllib.parse import parse_qs, urlparse
import zlib

HERE = Path(__file__).resolve().parent
FRM2_MAGIC = b'FRM2'
FRM2_HEADER_STRUCT = struct.Struct('<4sHHHHHHI')
FRM2_HEADER_SIZE = FRM2_HEADER_STRUCT.size  # 20 bytes
DEVICE_WIDTH = 480
DEVICE_HEIGHT = 800
VALID_SCALES = (1, 2, 4)
HID_MIN_MS = 80
HID_MAX_MS = 1500
HID_DEFAULT_KEY_MS = 0x80  # 128 ms -> "hid-home 80" / "hid-power 80"
MAX_BANDS_PER_FRAME = 256

_RGB565_TO_RGB_LUT = None
_RGB565_TO_RGBA_LUT = None
_LUT_LOCK = threading.Lock()


def _load_sibling(name, filename):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _ensure_luts():
    global _RGB565_TO_RGB_LUT, _RGB565_TO_RGBA_LUT
    if _RGB565_TO_RGB_LUT is not None:
        return _RGB565_TO_RGB_LUT, _RGB565_TO_RGBA_LUT
    with _LUT_LOCK:
        if _RGB565_TO_RGB_LUT is None:
            rgb = [None] * 65536
            rgba = [None] * 65536
            for px in range(65536):
                r5 = (px >> 11) & 0x1F
                g6 = (px >> 5) & 0x3F
                b5 = px & 0x1F
                r = (r5 << 3) | (r5 >> 2)
                g = (g6 << 2) | (g6 >> 4)
                b = (b5 << 3) | (b5 >> 2)
                rgb[px] = bytes((r, g, b))
                rgba[px] = bytes((r, g, b, 255))
            _RGB565_TO_RGB_LUT = tuple(rgb)
            _RGB565_TO_RGBA_LUT = tuple(rgba)
    return _RGB565_TO_RGB_LUT, _RGB565_TO_RGBA_LUT


@dataclass(frozen=True)
class Frame2BandHeader:
    magic: bytes
    width: int
    height: int
    y0: int
    rows_encoded: int
    scale: int
    flags: int
    payload_bytes: int


@dataclass
class Frame2Result:
    width: int
    height: int
    scale: int
    flags: int
    rgb: bytes
    band_count: int
    total_payload_bytes: int
    total_wire_bytes: int
    transfer_ms: float = 0.0
    decode_ms: float = 0.0
    _rgba_cache: bytes = None

    def rgba(self):
        if self._rgba_cache is None:
            self._rgba_cache = rgb_to_rgba(self.rgb)
        return self._rgba_cache

    def to_png(self, compress_level=6):
        return encode_png_rgb(self.rgb, self.width, self.height, compress_level=compress_level)


def parse_frm2_header(data):
    """Parse and validate a 20-byte FRM2 little-endian band header."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError('FRM2 band data must be bytes-like')
    if len(data) < FRM2_HEADER_SIZE:
        raise ValueError(f'FRM2 band too short: {len(data)} < {FRM2_HEADER_SIZE}')
    magic, width, height, y0, rows_encoded, scale, flags, payload_bytes = FRM2_HEADER_STRUCT.unpack_from(data, 0)
    if magic != FRM2_MAGIC:
        raise ValueError(f'Invalid FRM2 magic: {magic!r}')
    if scale not in VALID_SCALES:
        raise ValueError(f'Unsupported FRM2 scale: {scale}')
    if width == 0 or height == 0 or width > DEVICE_WIDTH or height > DEVICE_HEIGHT:
        raise ValueError(f'Invalid FRM2 dimensions: {width}x{height}')
    if rows_encoded == 0 or y0 + rows_encoded > height:
        raise ValueError(f'Invalid FRM2 band rows: y0={y0}, rows_encoded={rows_encoded}, height={height}')
    if payload_bytes % 2 != 0:
        raise ValueError(f'FRM2 RLE16 payload_bytes must be even: {payload_bytes}')
    expected_len = FRM2_HEADER_SIZE + payload_bytes
    if len(data) != expected_len:
        raise ValueError(f'FRM2 band size mismatch: got {len(data)}, expected {expected_len}')
    return Frame2BandHeader(
        magic=magic,
        width=width,
        height=height,
        y0=y0,
        rows_encoded=rows_encoded,
        scale=scale,
        flags=flags,
        payload_bytes=payload_bytes,
    )


def encode_rle16(pixels):
    """Encode a sequence of uint16 RGB565 pixels using PackBits-style RLE16."""
    n = len(pixels)
    out = bytearray()
    i = 0
    while i < n:
        # Check for a run of >= 2 identical pixels.
        run_val = pixels[i]
        run_len = 1
        while i + run_len < n and run_len < 0x8000 and pixels[i + run_len] == run_val:
            run_len += 1
        if run_len >= 2:
            out.extend(struct.pack('<HH', 0x8000 | (run_len - 1), run_val & 0xFFFF))
            i += run_len
            continue
        # Accumulate literal pixels until a run of >= 2 or chunk limit.
        lit_start = i
        i += 1
        while i < n and (i - lit_start) < 0x8000:
            if i + 1 < n and pixels[i] == pixels[i + 1]:
                break
            i += 1
        lit_len = i - lit_start
        out.extend(struct.pack('<H', lit_len - 1))
        out.extend(struct.pack(f'<{lit_len}H', *(p & 0xFFFF for p in pixels[lit_start:i])))
    return bytes(out)


def pack_frm2_band(width, height, y0, rows_encoded, scale, pixels, flags=0):
    """Pack a single FRM2 band (20-byte header + PackBits-style RLE16 payload)."""
    expected = width * rows_encoded
    if len(pixels) != expected:
        raise ValueError(f'Expected {expected} pixels, got {len(pixels)}')
    payload = encode_rle16(pixels)
    header = FRM2_HEADER_STRUCT.pack(
        FRM2_MAGIC, width, height, y0, rows_encoded, scale, flags, len(payload)
    )
    return header + payload


def decode_rle16(payload, expected_pixels):
    """Decode PackBits-style RLE16 payload into a list of uint16 RGB565 pixels."""
    if len(payload) % 2 != 0:
        raise ValueError(f'RLE16 payload length must be even: {len(payload)}')
    total_words = len(payload) // 2
    words = struct.unpack(f'<{total_words}H', payload) if total_words else ()
    pixels = []
    pos = 0
    while pos < total_words:
        hdr = words[pos]
        pos += 1
        count = (hdr & 0x7FFF) + 1
        if hdr & 0x8000:
            if pos >= total_words:
                raise ValueError('Truncated RLE16 repeat run value')
            val = words[pos]
            pos += 1
            pixels.extend([val] * count)
        else:
            if pos + count > total_words:
                raise ValueError(f'Truncated RLE16 literal run: need {count} words, have {total_words - pos}')
            pixels.extend(words[pos:pos + count])
            pos += count
        if len(pixels) > expected_pixels:
            raise ValueError(f'RLE16 decoded pixel overrun: {len(pixels)} > {expected_pixels}')
    if len(pixels) != expected_pixels:
        raise ValueError(f'RLE16 decoded pixel count mismatch: got {len(pixels)}, expected {expected_pixels}')
    return pixels


def decode_rle16_to_rgb(payload, expected_pixels):
    """Fast-path RLE16 decode directly into packed RGB888 bytes."""
    rgb_lut, _ = _ensure_luts()
    if len(payload) % 2 != 0:
        raise ValueError(f'RLE16 payload length must be even: {len(payload)}')
    total_words = len(payload) // 2
    words = struct.unpack(f'<{total_words}H', payload) if total_words else ()
    chunks = []
    decoded = 0
    pos = 0
    while pos < total_words:
        hdr = words[pos]
        pos += 1
        count = (hdr & 0x7FFF) + 1
        if hdr & 0x8000:
            if pos >= total_words:
                raise ValueError('Truncated RLE16 repeat run value')
            val = words[pos]
            pos += 1
            decoded += count
            if decoded > expected_pixels:
                raise ValueError(f'RLE16 decoded pixel overrun: {decoded} > {expected_pixels}')
            chunks.append(rgb_lut[val] * count)
        else:
            if pos + count > total_words:
                raise ValueError(f'Truncated RLE16 literal run: need {count} words, have {total_words - pos}')
            decoded += count
            if decoded > expected_pixels:
                raise ValueError(f'RLE16 decoded pixel overrun: {decoded} > {expected_pixels}')
            chunks.append(b''.join(rgb_lut[w] for w in words[pos:pos + count]))
            pos += count
    if decoded != expected_pixels:
        raise ValueError(f'RLE16 decoded pixel count mismatch: got {decoded}, expected {expected_pixels}')
    return b''.join(chunks)


def rgb565_to_rgb888(pixels):
    """Convert a sequence of uint16 RGB565 pixels to packed RGB888 bytes."""
    rgb_lut, _ = _ensure_luts()
    return b''.join(rgb_lut[p & 0xFFFF] for p in pixels)


def rgb565_to_rgba8888(pixels):
    """Convert a sequence of uint16 RGB565 pixels to packed RGBA8888 bytes."""
    _, rgba_lut = _ensure_luts()
    return b''.join(rgba_lut[p & 0xFFFF] for p in pixels)


def rgb_to_rgba(rgb):
    """Expand packed RGB888 bytes into packed RGBA8888 bytes with alpha=255."""
    if len(rgb) % 3 != 0:
        raise ValueError(f'RGB buffer length must be a multiple of 3: {len(rgb)}')
    pixel_count = len(rgb) // 3
    out = bytearray(pixel_count * 4)
    out[0::4] = rgb[0::3]
    out[1::4] = rgb[1::3]
    out[2::4] = rgb[2::3]
    out[3::4] = b'\xff' * pixel_count
    return bytes(out)


def assemble_frame2_bands(bands):
    """Decode and stitch one or more raw FRM2 bands into a complete Frame2Result."""
    if not bands:
        raise ValueError('At least one FRM2 band is required')
    t0 = time.monotonic()
    first_hdr = parse_frm2_header(bands[0])
    width, height, scale = first_hdr.width, first_hdr.height, first_hdr.scale
    row_bytes = width * 3
    frame = bytearray(height * row_bytes)
    covered = bytearray(height)
    total_payload = 0
    total_wire = 0
    flags = first_hdr.flags

    for raw in bands:
        hdr = parse_frm2_header(raw)
        if (hdr.width, hdr.height, hdr.scale) != (width, height, scale):
            raise ValueError(
                f'Inconsistent FRM2 geometry: expected {width}x{height}@{scale}x, '
                f'got {hdr.width}x{hdr.height}@{hdr.scale}x'
            )
        payload = memoryview(raw)[FRM2_HEADER_SIZE:]
        band_rgb = decode_rle16_to_rgb(payload, hdr.width * hdr.rows_encoded)
        dst_off = hdr.y0 * row_bytes
        frame[dst_off:dst_off + len(band_rgb)] = band_rgb
        covered[hdr.y0:hdr.y0 + hdr.rows_encoded] = b'\x01' * hdr.rows_encoded
        total_payload += hdr.payload_bytes
        total_wire += len(raw)
        flags |= hdr.flags

    missing = covered.count(0)
    if missing:
        raise ValueError(f'Incomplete FRM2 frame: {missing} of {height} rows missing')
    decode_ms = (time.monotonic() - t0) * 1000.0
    return Frame2Result(
        width=width,
        height=height,
        scale=scale,
        flags=flags,
        rgb=bytes(frame),
        band_count=len(bands),
        total_payload_bytes=total_payload,
        total_wire_bytes=total_wire,
        decode_ms=decode_ms,
    )


def _png_chunk(kind, data):
    return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data) & 0xFFFFFFFF)


def encode_png_rgb(rgb, width, height, compress_level=6):
    """Encode packed RGB888 bytes into a valid PNG byte string (zero dependencies)."""
    expected = width * height * 3
    if len(rgb) != expected:
        raise ValueError(f'RGB size mismatch: got {len(rgb)}, expected {expected}')
    stride = width * 3
    rows = b''.join(b'\x00' + rgb[y * stride:(y + 1) * stride] for y in range(height))
    return (
        b'\x89PNG\r\n\x1a\n'
        + _png_chunk(b'IHDR', struct.pack('>IIBBBBB', width, height, 8, 2, 0, 0, 0))
        + _png_chunk(b'IDAT', zlib.compress(rows, compress_level))
        + _png_chunk(b'IEND', b'')
    )


def encode_png_rgba(rgba, width, height, compress_level=6):
    """Encode packed RGBA8888 bytes into a valid PNG byte string (zero dependencies)."""
    expected = width * height * 4
    if len(rgba) != expected:
        raise ValueError(f'RGBA size mismatch: got {len(rgba)}, expected {expected}')
    stride = width * 4
    rows = b''.join(b'\x00' + rgba[y * stride:(y + 1) * stride] for y in range(height))
    return (
        b'\x89PNG\r\n\x1a\n'
        + _png_chunk(b'IHDR', struct.pack('>IIBBBBB', width, height, 8, 6, 0, 0, 0))
        + _png_chunk(b'IDAT', zlib.compress(rows, compress_level))
        + _png_chunk(b'IEND', b'')
    )


def map_canvas_to_device(cx, cy, canvas_w, canvas_h, device_w=DEVICE_WIDTH, device_h=DEVICE_HEIGHT):
    """Map browser canvas coordinates to GT-I9100 480x800 physical coordinates."""
    if canvas_w <= 0 or canvas_h <= 0:
        raise ValueError(f'Canvas dimensions must be positive: {canvas_w}x{canvas_h}')
    if device_w <= 0 or device_h <= 0:
        raise ValueError(f'Device dimensions must be positive: {device_w}x{device_h}')
    x = int(float(cx) * device_w / float(canvas_w))
    y = int(float(cy) * device_h / float(canvas_h))
    x = max(0, min(device_w - 1, x))
    y = max(0, min(device_h - 1, y))
    return x, y


def clamp_hid_ms(ms):
    return max(HID_MIN_MS, min(HID_MAX_MS, int(ms)))


def format_hid_swipe(x0, y0, x1, y1, ms=HID_DEFAULT_KEY_MS):
    """Format a validated lowercase-hex hid-swipe verb for GT-I9100 480x800."""
    x0 = max(0, min(DEVICE_WIDTH - 1, int(x0)))
    x1 = max(0, min(DEVICE_WIDTH - 1, int(x1)))
    y0 = max(0, min(DEVICE_HEIGHT - 1, int(y0)))
    y1 = max(0, min(DEVICE_HEIGHT - 1, int(y1)))
    dur = clamp_hid_ms(ms)
    return f'hid-swipe {x0:x} {y0:x} {x1:x} {y1:x} {dur:x}'


def format_hid_key(key, ms=HID_DEFAULT_KEY_MS):
    """Format a validated lowercase-hex hid-home or hid-power verb."""
    if key not in ('home', 'power'):
        raise ValueError(f'Unsupported HID key: {key!r}')
    dur = clamp_hid_ms(ms)
    return f'hid-{key} {dur:x}'


def capture_frame2(session, scale=2, y0_hex=False, clock=time.monotonic):
    """Capture a complete frame by looping `frame2 <scale> <y0>` with y0 += rows_encoded."""
    if scale not in VALID_SCALES:
        raise ValueError(f'Unsupported scale: {scale}')
    bands = []
    y0 = 0
    target_height = None
    t_start = clock()
    while True:
        if len(bands) >= MAX_BANDS_PER_FRAME:
            raise RuntimeError(f'FRM2 exceeded maximum band count ({MAX_BANDS_PER_FRAME})')
        if y0 == 0:
            verb = f'frame2 {scale}'
        else:
            y0_tok = f'{y0:x}' if y0_hex else str(y0)
            verb = f'frame2 {scale} {y0_tok}'
        _, payload = session.command(verb)
        hdr = parse_frm2_header(payload)
        if hdr.scale != scale:
            raise ValueError(f'FRM2 returned scale {hdr.scale}, requested {scale}')
        if target_height is None:
            target_height = hdr.height
        elif hdr.height != target_height:
            raise ValueError(f'FRM2 height changed mid-frame: {target_height} -> {hdr.height}')
        bands.append(payload)
        next_y0 = hdr.y0 + hdr.rows_encoded
        if next_y0 <= y0:
            raise ValueError(f'FRM2 did not advance y0: y0={y0}, hdr.y0={hdr.y0}, rows={hdr.rows_encoded}')
        y0 = next_y0
        if y0 >= target_height:
            break
    transfer_ms = (clock() - t_start) * 1000.0
    result = assemble_frame2_bands(bands)
    result.transfer_ms = transfer_ms
    return result


class LiveScreenController:
    """Thread-safe controller serializing frame2, hid-*, and fault-log over one serial session."""

    def __init__(self, session, serial_label='COM12', y0_hex=False, clock=time.monotonic):
        self.session = session
        self.serial_label = serial_label
        self.y0_hex = bool(y0_hex)
        self.clock = clock
        self.lock = threading.Lock()
        self._frame_times = deque(maxlen=16)
        self.frames_captured = 0
        self.last_transfer_ms = 0.0
        self.last_decode_ms = 0.0
        self.last_wire_bytes = 0
        self.last_bands = 0
        self.last_scale = 2

    def current_fps(self):
        if len(self._frame_times) < 2:
            return 0.0
        span = self._frame_times[-1] - self._frame_times[0]
        if span <= 0:
            return 0.0
        return (len(self._frame_times) - 1) / span

    def capture_frame(self, scale=2):
        with self.lock:
            result = capture_frame2(self.session, scale=scale, y0_hex=self.y0_hex, clock=self.clock)
            now = self.clock()
            self._frame_times.append(now)
            self.frames_captured += 1
            self.last_transfer_ms = result.transfer_ms
            self.last_decode_ms = result.decode_ms
            self.last_wire_bytes = result.total_wire_bytes
            self.last_bands = result.band_count
            self.last_scale = result.scale
            return result

    def send_swipe(self, x0, y0, x1, y1, ms=HID_DEFAULT_KEY_MS):
        verb = format_hid_swipe(x0, y0, x1, y1, ms)
        with self.lock:
            reply, _ = self.session.command(verb)
        return dict(ok=True, verb=verb, reply=reply)

    def send_key(self, key, ms=HID_DEFAULT_KEY_MS):
        verb = format_hid_key(key, ms)
        with self.lock:
            reply, _ = self.session.command(verb)
        return dict(ok=True, verb=verb, reply=reply)

    def fetch_fault_log(self):
        with self.lock:
            reply, payload = self.session.command('fault-log')
        text = payload.decode('utf-8', errors='replace')
        return dict(ok=True, reply=reply, bytes=len(payload), text=text)

    def status(self):
        return dict(
            ok=True,
            serial=self.serial_label,
            frames_captured=self.frames_captured,
            fps=round(self.current_fps(), 2),
            last_transfer_ms=round(self.last_transfer_ms, 1),
            last_decode_ms=round(self.last_decode_ms, 1),
            last_wire_bytes=self.last_wire_bytes,
            last_bands=self.last_bands,
            last_scale=self.last_scale,
        )


def build_html_page(default_scale=2, serial_label='COM12'):
    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>GT-I9100 Live Screen (FRM2)</title>
<style>
:root {{
  --bg: #0f1115;
  --panel: #181c23;
  --border: #2a3140;
  --text: #e6ebf5;
  --muted: #9aa4b8;
  --accent: #4c8dff;
  --accent-hover: #6aa0ff;
  --danger: #ff6b6b;
  --ok: #3dd68c;
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  background: var(--bg);
  color: var(--text);
  display: flex;
  flex-direction: column;
  align-items: center;
  min-height: 100vh;
  padding: 14px;
  gap: 12px;
}}
.toolbar {{
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: center;
  gap: 8px;
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 8px 12px;
  max-width: 820px;
  width: 100%;
}}
button {{
  background: #232936;
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 7px;
  padding: 6px 12px;
  font-size: 13px;
  cursor: pointer;
  transition: background 0.12s, border-color 0.12s;
}}
button:hover {{ background: #2d3546; border-color: #3f4b63; }}
button.active {{ background: var(--accent); border-color: var(--accent); color: #fff; font-weight: 600; }}
.stats {{
  display: flex;
  flex-wrap: wrap;
  gap: 14px;
  font-size: 12px;
  color: var(--muted);
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 6px 12px;
}}
.stats b {{ color: var(--text); font-variant-numeric: tabular-nums; }}
.stage {{
  position: relative;
  display: inline-flex;
  background: #000;
  border: 2px solid var(--border);
  border-radius: 14px;
  padding: 6px;
  box-shadow: 0 12px 32px rgba(0,0,0,0.45);
}}
canvas {{
  display: block;
  width: 360px;
  height: 600px;
  image-rendering: pixelated;
  cursor: crosshair;
  touch-action: none;
  border-radius: 8px;
  background: #050608;
}}
.log-panel {{
  display: none;
  max-width: 820px;
  width: 100%;
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 10px 12px;
}}
.log-panel.open {{ display: block; }}
.log-header {{
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 8px;
  font-size: 13px;
}}
pre {{
  margin: 0;
  max-height: 260px;
  overflow: auto;
  background: #0b0d11;
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 8px;
  font-size: 12px;
  line-height: 1.4;
  color: #cfe0ff;
  white-space: pre-wrap;
  word-break: break-all;
}}
#hidStatus {{ color: var(--ok); }}
#errStatus {{ color: var(--danger); }}
</style>
</head>
<body>
<div class="toolbar">
  <button id="btnScale1" onclick="setScale(1)">Scale 1x (480&times;800)</button>
  <button id="btnScale2" onclick="setScale(2)">Scale 2x (240&times;400)</button>
  <button onclick="sendKey('home')">Home (hid-home 80)</button>
  <button onclick="sendKey('power')">Power (hid-power 80)</button>
  <button onclick="fetchFaultLog()">Fault Log</button>
  <button id="btnPause" onclick="togglePause()">Pause</button>
  <button onclick="savePng()">Save PNG</button>
</div>
<div class="stats">
  <span>Port: <b>{serial_label}</b></span>
  <span>FPS: <b id="statFps">0.0</b></span>
  <span>Transfer: <b id="statXfer">0</b> ms</span>
  <span>Decode: <b id="statDec">0</b> ms</span>
  <span>Wire: <b id="statWire">0</b> KB</span>
  <span>Bands: <b id="statBands">0</b></span>
  <span>Res: <b id="statRes">-</b></span>
  <span id="hidStatus"></span>
  <span id="errStatus"></span>
</div>
<div class="stage">
  <canvas id="screen" width="240" height="400"></canvas>
</div>
<div id="logPanel" class="log-panel">
  <div class="log-header">
    <strong>Fault Log (fault-log)</strong>
    <button onclick="document.getElementById('logPanel').classList.remove('open')">Close</button>
  </div>
  <pre id="logContent"></pre>
</div>
<script>
const DEVICE_W = 480;
const DEVICE_H = 800;
let currentScale = {int(default_scale)};
let paused = false;
let frameTimes = [];
let dragStart = null;

const canvas = document.getElementById('screen');
const ctx = canvas.getContext('2d');

function updateScaleButtons() {{
  document.getElementById('btnScale1').classList.toggle('active', currentScale === 1);
  document.getElementById('btnScale2').classList.toggle('active', currentScale === 2);
}}

function setScale(s) {{
  currentScale = s;
  updateScaleButtons();
}}

function togglePause() {{
  paused = !paused;
  document.getElementById('btnPause').textContent = paused ? 'Resume' : 'Pause';
}}

function savePng() {{
  const a = document.createElement('a');
  a.href = '/api/frame?scale=' + currentScale + '&format=png&t=' + Date.now();
  a.download = 'i9100-frame-s' + currentScale + '-' + Date.now() + '.png';
  a.click();
}}

function mapEventToDevice(ev) {{
  const rect = canvas.getBoundingClientRect();
  const cx = ev.clientX - rect.left;
  const cy = ev.clientY - rect.top;
  const x = Math.max(0, Math.min(DEVICE_W - 1, Math.floor(cx * DEVICE_W / rect.width)));
  const y = Math.max(0, Math.min(DEVICE_H - 1, Math.floor(cy * DEVICE_H / rect.height)));
  return {{ x, y }};
}}

canvas.addEventListener('pointerdown', (ev) => {{
  canvas.setPointerCapture(ev.pointerId);
  const pt = mapEventToDevice(ev);
  dragStart = {{ x: pt.x, y: pt.y, t: performance.now() }};
}});

canvas.addEventListener('pointerup', async (ev) => {{
  if (!dragStart) return;
  const end = mapEventToDevice(ev);
  const elapsed = Math.round(performance.now() - dragStart.t);
  const isTap = Math.hypot(end.x - dragStart.x, end.y - dragStart.y) < 8;
  const ms = isTap ? 128 : Math.max(80, Math.min(1500, elapsed));
  const body = {{ x0: dragStart.x, y0: dragStart.y, x1: end.x, y1: end.y, ms }};
  dragStart = null;
  try {{
    const res = await fetch('/api/swipe', {{
      method: 'POST',
      headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify(body),
    }});
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
    document.getElementById('hidStatus').textContent = data.verb + ' -> ' + data.reply;
    document.getElementById('errStatus').textContent = '';
  }} catch (e) {{
    document.getElementById('errStatus').textContent = 'HID err: ' + e.message;
  }}
}});

async function sendKey(key) {{
  try {{
    const res = await fetch('/api/key', {{
      method: 'POST',
      headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify({{ key, ms: 128 }}),
    }});
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
    document.getElementById('hidStatus').textContent = data.verb + ' -> ' + data.reply;
    document.getElementById('errStatus').textContent = '';
  }} catch (e) {{
    document.getElementById('errStatus').textContent = 'Key err: ' + e.message;
  }}
}}

async function fetchFaultLog() {{
  const panel = document.getElementById('logPanel');
  const pre = document.getElementById('logContent');
  panel.classList.add('open');
  pre.textContent = 'Loading fault-log...';
  try {{
    const res = await fetch('/api/fault-log');
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
    pre.textContent = data.text || '(empty fault-log, 0 bytes)';
    document.getElementById('errStatus').textContent = '';
  }} catch (e) {{
    pre.textContent = 'Error: ' + e.message;
  }}
}}

async function frameLoop() {{
  updateScaleButtons();
  while (true) {{
    if (paused) {{
      await new Promise(r => setTimeout(r, 120));
      continue;
    }}
    try {{
      const res = await fetch('/api/frame?scale=' + currentScale + '&format=rgba', {{ cache: 'no-store' }});
      if (!res.ok) {{
        const msg = await res.text();
        throw new Error(msg || ('HTTP ' + res.status));
      }}
      const w = parseInt(res.headers.get('X-Frame-Width') || '0', 10);
      const h = parseInt(res.headers.get('X-Frame-Height') || '0', 10);
      const xfer = res.headers.get('X-Frame-Transfer-Ms') || '0';
      const dec = res.headers.get('X-Frame-Decode-Ms') || '0';
      const wire = parseInt(res.headers.get('X-Frame-Wire-Bytes') || '0', 10);
      const bands = res.headers.get('X-Frame-Bands') || '0';
      const buf = await res.arrayBuffer();
      if (w > 0 && h > 0 && buf.byteLength === w * h * 4) {{
        if (canvas.width !== w || canvas.height !== h) {{
          canvas.width = w;
          canvas.height = h;
        }}
        ctx.putImageData(new ImageData(new Uint8ClampedArray(buf), w, h), 0, 0);
        const now = performance.now();
        frameTimes.push(now);
        if (frameTimes.length > 16) frameTimes.shift();
        const fps = frameTimes.length >= 2
          ? ((frameTimes.length - 1) * 1000 / (frameTimes[frameTimes.length - 1] - frameTimes[0]))
          : 0;
        document.getElementById('statFps').textContent = fps.toFixed(1);
        document.getElementById('statXfer').textContent = xfer;
        document.getElementById('statDec').textContent = dec;
        document.getElementById('statWire').textContent = (wire / 1024).toFixed(1);
        document.getElementById('statBands').textContent = bands;
        document.getElementById('statRes').textContent = w + 'x' + h;
        document.getElementById('errStatus').textContent = '';
      }}
    }} catch (e) {{
      document.getElementById('errStatus').textContent = 'Frame err: ' + e.message;
      await new Promise(r => setTimeout(r, 400));
    }}
  }}
}}
frameLoop();
</script>
</body>
</html>
"""


def create_http_server(controller, host='127.0.0.1', port=8765, default_scale=2):
    """Create a zero-dependency ThreadingHTTPServer bound to LiveScreenController."""
    html_bytes = build_html_page(default_scale=default_scale, serial_label=controller.serial_label).encode('utf-8')

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def _send_json(self, code, obj):
            body = (json.dumps(obj) + '\n').encode('utf-8')
            self.send_response(code)
            self.send_header('Content-Type', 'application/json; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self):
            length = int(self.headers.get('Content-Length', '0'))
            if length <= 0 or length > 65536:
                raise ValueError('Invalid JSON body length')
            return json.loads(self.rfile.read(length).decode('utf-8'))

        def do_GET(self):
            parsed = urlparse(self.path)
            if parsed.path in ('/', '/index.html'):
                self.send_response(HTTPStatus.OK)
                self.send_header('Content-Type', 'text/html; charset=utf-8')
                self.send_header('Content-Length', str(len(html_bytes)))
                self.send_header('Cache-Control', 'no-store')
                self.end_headers()
                self.wfile.write(html_bytes)
                return
            if parsed.path == '/api/status':
                self._send_json(HTTPStatus.OK, controller.status())
                return
            if parsed.path == '/api/fault-log':
                try:
                    self._send_json(HTTPStatus.OK, controller.fetch_fault_log())
                except Exception as exc:
                    self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, dict(ok=False, error=str(exc)))
                return
            if parsed.path == '/api/frame':
                qs = parse_qs(parsed.query)
                try:
                    scale = int(qs.get('scale', [str(default_scale)])[0])
                    if scale not in VALID_SCALES:
                        raise ValueError(f'Unsupported scale: {scale}')
                    fmt = qs.get('format', ['rgba'])[0].lower()
                    if fmt not in ('rgba', 'png'):
                        raise ValueError(f'Unsupported format: {fmt}')
                    frame = controller.capture_frame(scale=scale)
                    body = frame.to_png(compress_level=1) if fmt == 'png' else frame.rgba()
                    content_type = 'image/png' if fmt == 'png' else 'application/octet-stream'
                    self.send_response(HTTPStatus.OK)
                    self.send_header('Content-Type', content_type)
                    self.send_header('Content-Length', str(len(body)))
                    self.send_header('Cache-Control', 'no-store')
                    self.send_header('X-Frame-Width', str(frame.width))
                    self.send_header('X-Frame-Height', str(frame.height))
                    self.send_header('X-Frame-Scale', str(frame.scale))
                    self.send_header('X-Frame-Bands', str(frame.band_count))
                    self.send_header('X-Frame-Wire-Bytes', str(frame.total_wire_bytes))
                    self.send_header('X-Frame-Transfer-Ms', f'{frame.transfer_ms:.1f}')
                    self.send_header('X-Frame-Decode-Ms', f'{frame.decode_ms:.1f}')
                    self.end_headers()
                    self.wfile.write(body)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, dict(ok=False, error=str(exc)))
                except Exception as exc:
                    self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, dict(ok=False, error=str(exc)))
                return
            self._send_json(HTTPStatus.NOT_FOUND, dict(ok=False, error='Not found'))

        def do_POST(self):
            parsed = urlparse(self.path)
            if parsed.path == '/api/swipe':
                try:
                    req = self._read_json()
                    if 'cw' in req and 'ch' in req:
                        x0, y0 = map_canvas_to_device(req['cx0'], req['cy0'], req['cw'], req['ch'])
                        x1, y1 = map_canvas_to_device(req['cx1'], req['cy1'], req['cw'], req['ch'])
                    else:
                        x0, y0 = int(req['x0']), int(req['y0'])
                        x1, y1 = int(req['x1']), int(req['y1'])
                    ms = int(req.get('ms', HID_DEFAULT_KEY_MS))
                    self._send_json(HTTPStatus.OK, controller.send_swipe(x0, y0, x1, y1, ms))
                except (KeyError, TypeError, ValueError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, dict(ok=False, error=str(exc)))
                except Exception as exc:
                    self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, dict(ok=False, error=str(exc)))
                return
            if parsed.path == '/api/key':
                try:
                    req = self._read_json()
                    key = str(req['key'])
                    ms = int(req.get('ms', HID_DEFAULT_KEY_MS))
                    self._send_json(HTTPStatus.OK, controller.send_key(key, ms))
                except (KeyError, TypeError, ValueError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, dict(ok=False, error=str(exc)))
                except Exception as exc:
                    self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, dict(ok=False, error=str(exc)))
                return
            self._send_json(HTTPStatus.NOT_FOUND, dict(ok=False, error='Not found'))

    return ThreadingHTTPServer((host, port), Handler)


def build_arg_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--serial', default='COM12',
                        help='Windows COM port or PnP device interface path (default: COM12)')
    parser.add_argument('--expect', default=None,
                        help='Expected 16-hex kernel build tag (or supply --kernel)')
    parser.add_argument('--kernel', type=Path, default=None,
                        help='Path to mach_kernel to derive the 16-hex build tag')
    parser.add_argument('--scale', type=int, choices=VALID_SCALES, default=2,
                        help='Capture scale factor: 1 (480x800), 2 (240x400), or 4 (120x200)')
    parser.add_argument('--timeout', type=int, default=20,
                        help='Per-command serial timeout in seconds (default: 20)')
    parser.add_argument('--y0-hex', action='store_true',
                        help='Format band y0 offsets in lowercase hex instead of decimal')
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--once', type=Path, metavar='OUT_PNG',
                      help='Capture a single FRM2 frame and write PNG to OUT_PNG')
    mode.add_argument('--serve', action='store_true',
                      help='Start local browser live-screen & mouse-control HTTP server')
    parser.add_argument('--host', default='127.0.0.1',
                        help='HTTP server bind address for --serve (default: 127.0.0.1)')
    parser.add_argument('--port', type=int, default=8765,
                        help='HTTP server port for --serve (default: 8765)')
    return parser


def main(argv=None):
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    forensic = _load_sibling('live_screen_forensic', 'forensic-session.py')
    expected_tag = args.expect
    if not expected_tag:
        if args.kernel is None:
            parser.error('Either --expect <16-hex-tag> or --kernel <path> is required')
        live_mem = _load_sibling('live_screen_memory', 'live-memory.py')
        expected_tag = live_mem.Symbols(args.kernel).tag
    forensic.Receiver(expected_tag, allow_input_test=True)

    def record(phase, **fields):
        row = dict(time=datetime.now(timezone.utc).isoformat(), phase=phase, **fields)
        if phase in ('OPEN_OK', 'DTR_OK', 'IDENTITY_OK', 'STOP', 'CLOSED'):
            print(json.dumps(row), flush=True)

    capture = io.BytesIO()
    transport = None
    try:
        transport = forensic.WinTransport(args.serial, record)
        session = forensic.Session(
            transport, expected_tag, record, capture,
            timeout=args.timeout, allow_input_test=True,
        )
        session.handshake()
        controller = LiveScreenController(session, serial_label=args.serial, y0_hex=args.y0_hex)
        if args.once is not None:
            frame = controller.capture_frame(scale=args.scale)
            png = frame.to_png(compress_level=6)
            args.once.parent.mkdir(parents=True, exist_ok=True)
            args.once.write_bytes(png)
            summary = dict(
                output=str(args.once),
                width=frame.width,
                height=frame.height,
                scale=frame.scale,
                bands=frame.band_count,
                wire_bytes=frame.total_wire_bytes,
                png_bytes=len(png),
                transfer_ms=round(frame.transfer_ms, 1),
                decode_ms=round(frame.decode_ms, 1),
                png_sha256=hashlib.sha256(png).hexdigest(),
            )
            print(json.dumps(summary, indent=2), flush=True)
        else:
            server = create_http_server(
                controller, host=args.host, port=args.port, default_scale=args.scale
            )
            print(
                json.dumps(dict(
                    phase='SERVING',
                    url=f'http://{args.host}:{args.port}/',
                    serial=args.serial,
                    scale=args.scale,
                )),
                flush=True,
            )
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass
            finally:
                server.server_close()
    finally:
        if transport is not None:
            transport.close()
            record('CLOSED')


if __name__ == '__main__':
    main()
