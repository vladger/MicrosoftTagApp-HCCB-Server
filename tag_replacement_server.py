#!/usr/bin/env python3
"""
Microsoft Tag Replacement Resolution Server & Web Admin Panel
-------------------------------------------------------------
Implements:
  - GET /                            : Web Admin Panel (URL / Text / Phone, Expiry, Featured 3-item selector)
  - GET /api/links                   : List all registered Tag entries
  - POST /api/links                  : Create a new Tag entry (auto or manual IDs, optional expiry)
  - POST /api/links/<tid>/featured   : Toggle Featured status (max 3 featured items)
  - DELETE /api/links/<tid>          : Delete a Tag entry
  - GET /api/hccb/<tid>.svg          : Render scannable 5x10 HCCB SVG for any TID
  - GET /api/icon/<tid>.png          : Render 72x72 PNG icon for Featured Items feed
  - GET /text/<tid>                  : Mobile-friendly in-app HTML view for Text tags
  - GET /feeds/featured              : Atom XML feed for in-app Featured Items (up to 3 items)
  - GET /tag/Help/Android/default.aspx : In-app Help WebView page (?sc=apphome|settings|history|...)
  - GET /R/2/T.aspx                  : Microsoft Tag Resolution XML endpoint (decrypts C= parameter)
  - GET /R/2/T/E.aspx                : Microsoft Tag Direct Experience redirect endpoint
  - GET /Debug/Tag/<tid>.aspx        : Unencrypted debug resolution endpoint

Usage:
  python3 tag_replacement_server.py --host 0.0.0.0 --port 516
"""

import argparse
import base64
import datetime as dt
import hmac
import html
import os
import threading
import io
import json
import re
import struct
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, List, Optional

from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from PIL import Image, ImageDraw

# ---------------------------------------------------------------------------
# 1. Microsoft Tag AppKey & ASP.NET UrlToken + AES-128-CBC Decryption
# ---------------------------------------------------------------------------
APP_KEY = "CO8fkZrgxE2_r3f_aDtt3g2__1cVW-VfE-7MKsF_vUajw2NPGHPF_sPkaJqOvvtiFUSA2"


def url_token_decode(s: str) -> bytes:
    """ASP.NET HttpServerUtility.UrlTokenDecode (last char is '0', '1', or '2' pad count)."""
    if not s:
        return b""
    pad_char = s[-1]
    if pad_char in ("0", "1", "2") and len(s) >= 2:
        pad_count = int(pad_char)
        body = s[:-1]
    else:
        pad_count = (4 - len(s) % 4) % 4
        body = s
    b64 = body.replace("-", "+").replace("_", "/") + ("=" * pad_count)
    return base64.b64decode(b64)


def url_token_encode(b: bytes) -> str:
    """ASP.NET HttpServerUtility.UrlTokenEncode."""
    if not b:
        return ""
    enc = base64.b64encode(b).decode("ascii")
    pad_count = enc.count("=")
    return enc.rstrip("=").replace("+", "-").replace("/", "_") + str(pad_count)


AES_KEY = url_token_decode(APP_KEY[23:46])[:16]
AES_IV = url_token_decode(APP_KEY[46:69])[:16]


def decrypt_query_c(c_param: str) -> Dict[str, str]:
    raw = url_token_decode(c_param)
    cipher = Cipher(algorithms.AES(AES_KEY), modes.CBC(AES_IV))
    dec = cipher.decryptor()
    padded = dec.update(raw) + dec.finalize()
    unpadder = sym_padding.PKCS7(128).unpadder()
    plain = (unpadder.update(padded) + unpadder.finalize()).decode("utf-8", errors="replace")
    parsed = urllib.parse.parse_qs(plain, keep_blank_values=True)
    return {k: v[0] for k, v in parsed.items()}


def encrypt_query_c(params: str) -> str:
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(params.encode("utf-8")) + padder.finalize()
    cipher = Cipher(algorithms.AES(AES_KEY), modes.CBC(AES_IV))
    enc = cipher.encryptor()
    return url_token_encode(enc.update(padded) + enc.finalize())


# ---------------------------------------------------------------------------
# 2. HCCB 5x10 Encoder (Matches libtagdecoder.so)
# ---------------------------------------------------------------------------
XOR_MASK = bytes([
    0x0f, 0x4d, 0x94, 0x17, 0x48, 0x3a, 0x86, 0x1c, 0x02, 0xf8,
    0xe3, 0xe8, 0x96, 0xe8, 0x07, 0x4c, 0xd1, 0xf7, 0x18, 0x3b,
    0x18, 0xcf, 0xc9, 0x77, 0x23, 0x63, 0x04, 0x30, 0xfd, 0xc8,
    0x2f, 0xcb, 0x21, 0x04, 0xc4, 0x88, 0x05, 0x5a, 0x43, 0xd3,
    0xe2, 0x88, 0x6a, 0x8a, 0x70, 0xd1, 0x9b, 0xe6, 0x99, 0x69,
    0x10, 0x47, 0x5f, 0x80, 0x83, 0x06, 0x24, 0xb2, 0x53, 0xfd,
    0x64, 0x78, 0x90, 0x5a, 0x62, 0x50, 0xc6, 0x4a, 0x49, 0xdf,
    0x7d, 0x2c, 0x9b, 0x08, 0x86, 0x0c, 0x7a, 0x61, 0x2b, 0x6a,
    0xa5, 0xd1, 0x07, 0x12, 0x30, 0x46, 0xce, 0x40, 0x4b, 0x77,
    0x86, 0xea, 0x2b, 0xcb, 0x42, 0xfe, 0x8a, 0x8a, 0x3d, 0xc1,
])

PALETTE_HEX = ["#000000", "#00ffff", "#ff00ff", "#ffff00"]
PALETTE_RGB = [(0, 0, 0), (0, 255, 255), (255, 0, 255), (255, 255, 0)]


def crc16_x25(data: bytes) -> int:
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8408 if (crc & 1) else (crc >> 1)
    return crc ^ 0xFFFF


class GF32:
    def __init__(self) -> None:
        self.m = 5
        self.n = 31
        self.poly = 0x25
        self.alpha_to = [0] * 32
        self.index_of = [0] * 32
        x = 1
        for i in range(31):
            self.alpha_to[i] = x
            self.index_of[x] = i
            x <<= 1
            if x & 32:
                x ^= self.poly
        self.index_of[0] = 31

    def mul(self, a: int, b: int) -> int:
        if a == 0 or b == 0:
            return 0
        return self.alpha_to[(self.index_of[a] + self.index_of[b]) % 31]


_GF32 = GF32()


def _rs_gen_poly32(nsym: int = 4) -> List[int]:
    g = [1]
    for i in range(1, nsym + 1):
        root = _GF32.alpha_to[i]
        ng = [0] * (len(g) + 1)
        for j, c in enumerate(g):
            ng[j] ^= _GF32.mul(c, root)
            ng[j + 1] ^= c
        g = ng
    return g


_RS_GEN_5 = _rs_gen_poly32(4)


def _split_syms5(data: bytes) -> List[int]:
    syms, cur, rem_s = [], 0, 5
    for b in data:
        rem_b, val = 8, b
        while rem_b > 0:
            take = min(rem_s, rem_b)
            cur = (cur << take) | (val >> (8 - take))
            val = (val << take) & 0xFF
            rem_b -= take
            rem_s -= take
            if rem_s == 0:
                syms.append(cur)
                cur = 0
                rem_s = 5
    if rem_s < 5:
        syms.append(cur << rem_s)
    return syms


def _compress_syms5(syms: List[int]) -> bytes:
    out = bytearray((len(syms) * 5 + 7) // 8)
    bi, rem_b = 0, 8
    for s in syms:
        val, rem_s = s, 5
        while rem_s > 0 and bi < len(out):
            take = min(rem_s, rem_b)
            chunk = (val >> (5 - take)) & ((1 << take) - 1)
            val = (val << take) & 0x1F
            out[bi] = ((out[bi] << take) | chunk) & 0xFF
            rem_s -= take
            rem_b -= take
            if rem_b == 0:
                bi += 1
                rem_b = 8
    if rem_b < 8 and bi < len(out):
        out[bi] = (out[bi] << rem_b) & 0xFF
    return bytes(out)


def encode_5x10_colors(prefix: int, code: int) -> List[int]:
    payload = struct.pack("<HI", prefix & 0xFFFF, code & 0xFFFFFFFF)
    msg = struct.pack("<H", crc16_x25(payload)) + payload
    data_syms = _split_syms5(msg)
    k, nsym = 27, 4
    bb = [0] * nsym
    for i in range(k - 1, -1, -1):
        d = data_syms[i] if i < len(data_syms) else 0
        fb = d ^ bb[nsym - 1]
        for j in range(nsym - 1, 0, -1):
            bb[j] = bb[j - 1] ^ _GF32.mul(fb, _RS_GEN_5[j])
        bb[0] = _GF32.mul(fb, _RS_GEN_5[0])
    rs_bytes = _compress_syms5(bb) + msg
    whitened = bytes(b ^ XOR_MASK[i % len(XOR_MASK)] for i, b in enumerate(rs_bytes))

    colors = []
    bi = 0
    while len(colors) < 46 and bi < len(whitened) * 8:
        b0 = (whitened[bi >> 3] >> (bi & 7)) & 1
        bi += 1
        b1 = ((whitened[bi >> 3] >> (bi & 7)) & 1) if bi < len(whitened) * 8 else 0
        bi += 1
        colors.append((b0 << 1) | b1)
    pad = 0
    while len(colors) < 46:
        colors.append(pad)
        pad = (pad + 1) & 3
    colors.extend([0, 1, 2, 3])
    return colors


def render_hccb_svg(prefix: int, code: int, scale: int = 8) -> str:
    rows, cols = 5, 10
    colors = encode_5x10_colors(prefix, code)
    w_tri = 9 * scale
    half_w = w_tri / 2.0
    tri_h = 7 * scale
    bar_h = 2 * scale
    row_step = tri_h + bar_h
    b_side = 3 * scale
    b_top = 3 * scale
    b_bot = 7 * scale
    quiet = 8 * scale
    grid_w = (cols + 1) * half_w
    grid_h = rows * tri_h + (rows + 1) * bar_h
    img_w = int(round(grid_w + 2 * (b_side + quiet)))
    img_h = int(round(grid_h + b_top + b_bot + 2 * quiet))
    ox = quiet + b_side
    oy = quiet + b_top

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {img_w} {img_h}" width="{img_w}" height="{img_h}">',
        f'<rect width="{img_w}" height="{img_h}" fill="#ffffff"/>',
        f'<rect x="{quiet}" y="{quiet}" width="{img_w - 2 * quiet}" height="{img_h - 2 * quiet}" fill="#000000"/>',
    ]
    for r in range(rows + 1):
        by = oy + r * row_step
        parts.append(f'<rect x="{ox}" y="{by}" width="{grid_w}" height="{bar_h}" fill="#ffffff"/>')
    for r in range(rows):
        y0 = oy + bar_h + r * row_step
        y1 = y0 + tri_h
        for c in range(cols):
            idx = r * cols + c
            cx = ox + (c + 1) * half_w
            if c % 2 == 0:
                pts = f"{cx - half_w},{y0} {cx + half_w},{y0} {cx},{y1}"
            else:
                pts = f"{cx},{y0} {cx - half_w},{y1} {cx + half_w},{y1}"
            parts.append(f'<polygon points="{pts}" fill="{PALETTE_HEX[colors[idx]]}"/>')
    parts.append("</svg>")
    return "\n".join(parts)


def render_hccb_icon_png(prefix: int, code: int) -> bytes:
    """Render a crisp 72x72 PNG icon of the Tag for the Featured Items feed."""
    rows, cols, scale = 5, 10, 2
    colors = encode_5x10_colors(prefix, code)
    w_tri = 9 * scale
    half_w = w_tri / 2.0
    tri_h = 7 * scale
    bar_h = 2 * scale
    row_step = tri_h + bar_h
    b_side, b_top, b_bot, quiet = 3 * scale, 3 * scale, 7 * scale, 4 * scale
    grid_w = (cols + 1) * half_w
    grid_h = rows * tri_h + (rows + 1) * bar_h
    img_w = int(round(grid_w + 2 * (b_side + quiet)))
    img_h = int(round(grid_h + b_top + b_bot + 2 * quiet))
    ox, oy = quiet + b_side, quiet + b_top

    img = Image.new("RGB", (img_w, img_h), (255, 255, 255))
    draw = ImageDraw.Draw(img)
    draw.rectangle([quiet, quiet, img_w - quiet - 1, img_h - quiet - 1], fill=(0, 0, 0))
    for r in range(rows + 1):
        by = oy + r * row_step
        draw.rectangle([ox, by, ox + grid_w - 1, by + bar_h - 1], fill=(255, 255, 255))
    for r in range(rows):
        y0 = oy + bar_h + r * row_step
        y1 = y0 + tri_h
        for c in range(cols):
            idx = r * cols + c
            cx = ox + (c + 1) * half_w
            pts = [(cx - half_w, y0), (cx + half_w, y0), (cx, y1)] if c % 2 == 0 else [(cx, y0), (cx - half_w, y1), (cx + half_w, y1)]
            draw.polygon(pts, fill=PALETTE_RGB[colors[idx]])

    img = img.resize((72, 72), Image.Resampling.NEAREST)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


# ---------------------------------------------------------------------------
# 3. Persistent JSON Store (Auto/Manual IDs, Expiry Date, Max-3 Featured)
# ---------------------------------------------------------------------------
def is_entry_expired(entry: dict) -> bool:
    exp = entry.get("expires_at")
    if not exp:
        return False
    try:
        exp_dt = dt.datetime.fromisoformat(exp)
        return dt.datetime.now() > exp_dt
    except Exception:
        return False


class TagStore:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._lock = threading.Lock()
        self.data = {"next_prefix": 1, "next_code": 1, "links": {}}
        if db_path.exists():
            try:
                self.data = json.loads(db_path.read_text(encoding="utf-8"))
            except Exception:
                pass
        else:
            self.save()

    def save(self) -> None:
        with self._lock:
            self.db_path.write_text(json.dumps(self.data, indent=2), encoding="utf-8")

    def add_link(
        self,
        title: str,
        url: str,
        kind: str = "Redirection",
        prefix: Optional[int] = None,
        code: Optional[int] = None,
        expires_at: Optional[str] = None,
        featured: bool = False,
    ) -> dict:
        use_auto_code = code is None
        p = int(self.data.get("next_prefix", 1)) if prefix is None else max(0, min(65535, int(prefix)))
        c = int(self.data.get("next_code", 1)) if code is None else max(0, min(4294967295, int(code)))
        tid = f"{p:05d}_{c:010d}"
        if featured and sum(1 for v in self.data["links"].values() if v.get("featured")) >= 3:
            featured = False
        entry = {
            "tid": tid,
            "prefix": p,
            "code": c,
            "title": title.strip() or tid,
            "url": url.strip(),
            "kind": kind,
            "expires_at": expires_at.strip() if expires_at else "",
            "featured": bool(featured),
            "views": 0,
        }
        self.data["links"][tid] = entry
        if use_auto_code:
            self.data["next_code"] = c + 1
        self.save()
        return entry

    def toggle_featured(self, tid: str) -> tuple[bool, str]:
        entry = self.data["links"].get(tid)
        if not entry:
            return False, "Not found"
        if entry.get("featured"):
            entry["featured"] = False
            self.save()
            return True, "Removed from Featured"
        count = sum(1 for v in self.data["links"].values() if v.get("featured"))
        if count >= 3:
            return False, "Maximum of 3 Featured items allowed"
        entry["featured"] = True
        self.save()
        return True, "Added to Featured"

    def get_featured(self) -> List[dict]:
        starred = [v for v in self.data["links"].values() if v.get("featured") and not is_entry_expired(v)]
        if starred:
            return starred[:3]
        return [v for v in self.data["links"].values() if not is_entry_expired(v)][:3]

    def get_link(self, tid: str) -> Optional[dict]:
        return self.data["links"].get(tid)

    def increment_views(self, tid: str) -> None:
        entry = self.data["links"].get(tid)
        if entry is not None:
            entry["views"] = int(entry.get("views", 0)) + 1
            self.save()

    def delete_link(self, tid: str) -> bool:
        if tid in self.data["links"]:
            del self.data["links"][tid]
            self.save()
            return True
        return False

    def list_links(self) -> List[dict]:
        out = []
        for v in self.data["links"].values():
            item = dict(v)
            item["expired"] = is_entry_expired(v)
            item["views"] = int(v.get("views", 0))
            out.append(item)
        return out


# ---------------------------------------------------------------------------
# 4. DataContract XML, Featured Atom Feed, Help WebView & Admin HTML
# ---------------------------------------------------------------------------
def format_associated_payload(entry: dict, host_header: str) -> tuple[str, str]:
    kind = entry.get("kind", "Redirection")
    val = entry.get("url", "").strip()
    if kind == "Phone":
        clean_num = re.sub(r"[^\d+*#]", "", val) if not val.lower().startswith("tel:") else val[4:]
        return f"tel:{clean_num}", "false"
    if kind == "Text":
        base = f"http://{host_header}" if host_header else ""
        return f"{base}/text/{entry['tid']}", "true"
    return val, "false"


def build_resolution_xml(entry: Optional[dict], tid: str, host_header: str = "") -> bytes:
    ns = "http://schemas.datacontract.org/2004/07/Microsoft.Tag.Resolution"
    if entry is None:
        xml = f"""<?xml version="1.0" encoding="utf-8"?>
<ResolutionResponse xmlns="{ns}">
  <Title>Unknown Tag ({html.escape(tid)})</Title>
  <IconUri></IconUri>
  <IsDefaultIcon>true</IsDefaultIcon>
  <AssociationStatus>None</AssociationStatus>
  <AssociatedPayload></AssociatedPayload>
  <Status>Deleted</Status>
  <ExperienceID>00000000-0000-0000-0000-000000000000</ExperienceID>
  <ExperienceKind>Unknown</ExperienceKind>
  <ScanID>0</ScanID>
  <ShouldEmbed>false</ShouldEmbed>
</ResolutionResponse>"""
    else:
        expired = is_entry_expired(entry)
        status_str = "Expired" if expired else "Active"
        payload, should_embed = ("", "false") if expired else format_associated_payload(entry, host_header)
        xml = f"""<?xml version="1.0" encoding="utf-8"?>
<ResolutionResponse xmlns="{ns}">
  <Title>{html.escape(entry["title"])}</Title>
  <IconUri></IconUri>
  <IsDefaultIcon>true</IsDefaultIcon>
  <AssociationStatus>Associated</AssociationStatus>
  <AssociatedPayload>{html.escape(payload)}</AssociatedPayload>
  <Status>{status_str}</Status>
  <ExperienceID>00000000-0000-0000-0000-000000000001</ExperienceID>
  <ExperienceKind>{html.escape(entry["kind"])}</ExperienceKind>
  <ScanID>1</ScanID>
  <ShouldEmbed>{should_embed}</ShouldEmbed>
</ResolutionResponse>"""
    return xml.encode("utf-8")


FEATURED_ALPHABET = "BCDFGHJKLMNPQRSTVWXZbcdfghjklmnpqrstvwxz23456789"


def encode_featured_id(prefix: int, code: int) -> str:
    """Encode (prefix, code) into Microsoft Tag's Base-48 ID (com.microsoft.tag.c.k)."""
    val = ((prefix & 0xFFFFFFFF) << 32) | (code & 0xFFFFFFFF)
    if val == 0:
        return FEATURED_ALPHABET[0]
    digits = []
    while val > 0:
        digits.append(FEATURED_ALPHABET[val % 48])
        val //= 48
    return "".join(reversed(digits))


def build_featured_feed_xml(items: List[dict], host_header: str) -> bytes:
    base = f"http://{host_header}" if host_header else "http://localhost:516"
    now_iso = dt.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
    entries_xml = []
    for item in items[:3]:
        tid = item["tid"]
        kind_label = "Dialer Number" if item["kind"] == "Phone" else ("In-App Note" if item["kind"] == "Text" else "Featured Link")
        summary = f"{kind_label}: {item['url'][:80]}"
        entries_xml.append(f"""  <entry>
    <id>tag:{encode_featured_id(item["prefix"], item["code"])}</id>
    <title>{html.escape(item["title"])}</title>
    <link href="{base}/R/2/T/E.aspx?TID={html.escape(tid)}"/>
    <updated>{now_iso}</updated>
    <summary>{html.escape(summary)}</summary>
    <f:icon>{base}/api/icon/{html.escape(tid)}.png</f:icon>
  </entry>""")

    feed = f"""<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom" xmlns:f="urn:schemas-microsoft-com:tag:2011:06:featured">
  <title>Featured Tags</title>
  <link href="{base}/feeds/featured"/>
  <updated>{now_iso}</updated>
  <id>tag:featured-feed</id>
  <author><name>Tag Replacement Server</name></author>
{chr(10).join(entries_xml)}
</feed>"""
    return feed.encode("utf-8")


def build_text_html(entry: dict) -> bytes:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{html.escape(entry["title"])}</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #f8fafc; margin: 0; padding: 20px; }}
    .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 14px; padding: 20px; }}
    h1 {{ font-size: 18px; margin: 0 0 12px; color: #22d3ee; }}
    .body {{ font-size: 16px; line-height: 1.55; white-space: pre-wrap; word-break: break-word; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>{html.escape(entry["title"])}</h1>
    <div class="body">{html.escape(entry["url"])}</div>
  </div>
</body>
</html>""".encode("utf-8")


def build_help_html(section: str) -> bytes:
    sections = {
        "apphome": ("Home &amp; Featured Tags", "Tap the camera button to scan any 4-color HCCB Tag or QR code. Tap any item in Featured Items to open its linked experience directly."),
        "scanmode": ("Scanning a Tag", "Hold your camera steady over the Tag's black border and colored triangles. Ensure even lighting and avoid glare on glossy prints."),
        "history": ("Scan History", "Previously scanned Tags are saved locally on your device so you can reopen links, text notes, or phone numbers anytime."),
        "settings": ("Settings", "Configure vibration, sound feedback, and camera focus preferences for scanning."),
        "tagcontent": ("Tag Content", "Tags can open web links, display in-app text notes, or launch your phone dialer."),
        "overview": ("About Tag Server", "This app is connected to your self-hosted Microsoft Tag Replacement Server."),
    }
    title, desc = sections.get(section, ("Microsoft Tag Help", "Point your camera at a Microsoft Tag (HCCB) or QR code to scan it."))
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{title}</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #f8fafc; margin: 0; padding: 18px; line-height: 1.5; }}
    .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 14px; padding: 18px; margin-bottom: 14px; }}
    h1 {{ font-size: 19px; color: #22d3ee; margin: 0 0 8px; }}
    h2 {{ font-size: 15px; color: #e2e8f0; margin: 0 0 6px; }}
    p {{ color: #cbd5e1; font-size: 14px; margin: 0; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>{title}</h1>
    <p>{desc}</p>
  </div>
  <div class="card">
    <h2>Supported Tag Types</h2>
    <p><strong>Link (URL):</strong> Opens in browser.<br/><strong>Text:</strong> Displays inside the app.<br/><strong>Number:</strong> Opens the phone dialer.</p>
  </div>
</body>
</html>""".encode("utf-8")


ADMIN_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Microsoft Tag Replacement Server</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #f8fafc; margin: 0; padding: 24px; }
    .wrap { max-width: 980px; margin: 0 auto; }
    h1 { font-size: 22px; margin: 0 0 6px; }
    .sub { color: #94a3b8; font-size: 14px; margin-bottom: 24px; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 14px; padding: 20px; margin-bottom: 20px; }
    .row { display: flex; gap: 12px; flex-wrap: wrap; align-items: flex-start; }
    input, select, textarea { background: #0f172a; border: 1px solid #334155; color: #f8fafc; padding: 10px 12px; border-radius: 8px; font-size: 14px; font-family: inherit; }
    input[name="title"] { flex: 1; min-width: 170px; }
    .payload-wrap { flex: 2; min-width: 240px; display: flex; }
    .payload-wrap input, .payload-wrap textarea { width: 100%; box-sizing: border-box; }
    input[name="prefix"] { width: 105px; }
    input[name="code"] { width: 135px; }
    button { background: #06b6d4; color: #0f172a; border: none; padding: 10px 18px; border-radius: 8px; font-weight: 600; cursor: pointer; }
    button:hover { background: #22d3ee; }
    button.del { background: #334155; color: #fda4af; padding: 6px 10px; font-size: 12px; }
    button.feat { background: #1e293b; color: #94a3b8; border: 1px solid #334155; padding: 6px 10px; font-size: 12px; }
    button.feat.on { background: #eab308; color: #0f172a; border-color: #eab308; }
    .hint { color: #94a3b8; font-size: 12px; margin-top: 8px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(270px, 1fr)); gap: 16px; }
    .item { background: #0f172a; border: 1px solid #334155; border-radius: 12px; padding: 14px; display: flex; flex-direction: column; gap: 10px; }
    .tid { font-family: monospace; color: #22d3ee; font-size: 13px; }
    .badge { display: inline-block; font-size: 11px; padding: 2px 7px; border-radius: 99px; background: #1e293b; color: #cbd5e1; border: 1px solid #334155; margin-left: 6px; }
    .badge.exp { background: #7f1d1d; color: #fecaca; border-color: #991b1b; }
    .url { color: #94a3b8; font-size: 12px; word-break: break-all; white-space: pre-wrap; }
    .tag-box { background: #ffffff; border-radius: 8px; padding: 8px; text-align: center; }
    .tag-box img { max-width: 160px; height: auto; }
    .actions { display: flex; justify-content: space-between; align-items: center; gap: 6px; }
    a.dl { color: #38bdf8; font-size: 12px; text-decoration: none; }
    .feat-bar { display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; font-size: 13px; color: #cbd5e1; }
  </style>
</head>
<body>
  <div class="wrap">
    <h1>Microsoft Tag Replacement Server</h1>
    <div class="sub">Manage URLs, in-app Text, Phone numbers, Expiry dates, and up to 3 Featured Items shown on the app's home screen.</div>
    <div class="card">
      <form id="add-form">
        <div class="row">
          <select id="kind-select" name="kind">
            <option value="Redirection">Link (URL)</option>
            <option value="Text">Text (In-App)</option>
            <option value="Phone">Number (Dialer)</option>
          </select>
          <input name="title" placeholder="Title (e.g. My Website)" required />
          <div class="payload-wrap" id="payload-wrap">
            <input id="payload-input" name="url" type="url" placeholder="https://example.com" required />
          </div>
        </div>
        <div class="row" style="margin-top: 10px; align-items: center;">
          <input name="prefix" type="number" min="0" max="65535" placeholder="Prefix (auto)" />
          <input name="code" type="number" min="0" max="4294967295" placeholder="Code (auto)" />
          <label style="font-size:12px; color:#94a3b8; display:flex; align-items:center; gap:6px;">
            <span>Expires:</span>
            <input name="expires_at" type="datetime-local" />
          </label>
          <button type="submit">Create Tag</button>
        </div>
        <div class="hint" id="type-hint">Opens the URL in the browser. Leave Prefix, Code, and Expires blank for defaults.</div>
      </form>
    </div>
    <div class="feat-bar">
      <span>Featured Items: <strong id="feat-count" style="color:#eab308">0 / 3</strong> &middot; Total Views: <strong id="total-views" style="color:#22d3ee">0</strong></span>
      <span style="font-size:12px; color:#64748b;">Endpoints: /feeds/featured &middot; /tag/Help/Android/default.aspx</span>
    </div>
    <div id="list" class="grid"></div>
  </div>
  <script>
    const kindSelect = document.getElementById('kind-select');
    const payloadWrap = document.getElementById('payload-wrap');
    const typeHint = document.getElementById('type-hint');

    function updatePayloadField() {
      const kind = kindSelect.value;
      if (kind === 'Text') {
        payloadWrap.innerHTML = '<textarea id="payload-input" name="url" rows="3" placeholder="Enter text to show inside the app..." required></textarea>';
        typeHint.textContent = 'Displays this text inside the Microsoft Tag app (without leaving to an external browser).';
      } else if (kind === 'Phone') {
        payloadWrap.innerHTML = '<input id="payload-input" name="url" type="tel" placeholder="+15551234567" required />';
        typeHint.textContent = 'Automatically opens the phone dialer (tel:) with this number.';
      } else {
        payloadWrap.innerHTML = '<input id="payload-input" name="url" type="url" placeholder="https://example.com" required />';
        typeHint.textContent = 'Opens the URL in the browser. Leave Prefix, Code, and Expires blank for defaults.';
      }
    }
    kindSelect.addEventListener('change', updatePayloadField);

    async function loadLinks() {
      const res = await fetch('/api/links');
      const items = await res.json();
      const featCount = items.filter(i => i.featured).length;
      document.getElementById('feat-count').textContent = featCount + ' / 3';
      const totalViews = items.reduce((s, i) => s + (i.views || 0), 0);
      document.getElementById('total-views').textContent = String(totalViews);
      const el = document.getElementById('list');
      el.innerHTML = '';
      for (const item of items) {
        const card = document.createElement('div');
        card.className = 'item';
        const kindLabel = item.kind === 'Phone' ? 'Number' : (item.kind === 'Text' ? 'Text' : 'URL');
        const expBadge = item.expired ? '<span class="badge exp">Expired</span>' : (item.expires_at ? `<span class="badge">Exp: ${item.expires_at.replace('T',' ')}</span>` : '');
        card.innerHTML = `
          <div>
            <div style="font-weight:600">${item.title}<span class="badge">${kindLabel}</span>${expBadge}</div>
            <div style="display:flex; justify-content:space-between; align-items:center;"><span class="tid">${item.tid}</span><span class="badge">${item.views || 0} views</span></div>
            <div class="url">${item.url}</div>
          </div>
          <div class="tag-box"><img src="/api/hccb/${item.tid}.svg" alt="${item.tid}" /></div>
          <div class="actions">
            <a class="dl" href="/api/hccb/${item.tid}.svg" download="tag_${item.tid}.svg">SVG</a>
            <div style="display:flex; gap:6px;">
              <button class="feat ${item.featured ? 'on' : ''}">${item.featured ? '★ Featured' : '☆ Feature'}</button>
              <button class="del">Delete</button>
            </div>
          </div>
        `;
        card.querySelector('.feat').addEventListener('click', async () => {
          const r = await fetch('/api/links/' + item.tid + '/featured', { method: 'POST' });
          const j = await r.json();
          if (!j.ok) alert(j.message);
          loadLinks();
        });
        card.querySelector('.del').addEventListener('click', async () => {
          await fetch('/api/links/' + item.tid, { method: 'DELETE' });
          loadLinks();
        });
        el.appendChild(card);
      }
    }
    document.getElementById('add-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      const pRaw = fd.get('prefix').trim();
      const cRaw = fd.get('code').trim();
      await fetch('/api/links', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          title: fd.get('title'),
          url: fd.get('url'),
          kind: fd.get('kind'),
          prefix: pRaw === '' ? null : Number(pRaw),
          code: cRaw === '' ? null : Number(cRaw),
          expires_at: fd.get('expires_at') || ''
        })
      });
      e.target.reset();
      updatePayloadField();
      loadLinks();
    });
    loadLinks();
  </script>
</body>
</html>"""


def make_app_handler(store: TagStore):
    """Public handler for the Microsoft Tag Android app (no Web UI)."""
    class AppTagHandler(BaseHTTPRequestHandler):
        def _send(self, code: int, body: bytes, ctype: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)
            host_header = self.headers.get("Host", "")

            m_icon = re.fullmatch(r"/api/icon/(\d{5})_(\d{10})\.png", path)
            if m_icon:
                png = render_hccb_icon_png(int(m_icon.group(1)), int(m_icon.group(2)))
                self._send(200, png, "image/png")
                return

            m_txt = re.fullmatch(r"/text/(\d{5}_\d{10})", path)
            if m_txt:
                entry = store.get_link(m_txt.group(1))
                if not entry:
                    self._send(404, b"Not Found", "text/plain")
                    return
                self._send(200, build_text_html(entry), "text/html; charset=utf-8")
                return

            if path.startswith("/feeds/featured"):
                items = store.get_featured()
                xml_bytes = build_featured_feed_xml(items, host_header)
                self._send(200, xml_bytes, "application/atom+xml; charset=utf-8")
                return

            if path.startswith("/tag/Help"):
                section = qs.get("sc", ["apphome"])[0]
                self._send(200, build_help_html(section), "text/html; charset=utf-8")
                return

            tid = None
            if path.startswith("/R/"):
                c_param = qs.get("C", [""])[0]
                if c_param:
                    try:
                        dec = decrypt_query_c(c_param)
                        tid = dec.get("TID")
                    except Exception as exc:
                        print(f"[RESOLVE ERROR] Failed to decrypt C parameter: {exc}")
                elif "TID" in qs:
                    tid = qs["TID"][0]
            elif path.startswith("/Debug/Tag/"):
                tid = path.split("/")[-1].replace(".aspx", "")

            if tid is not None:
                entry = store.get_link(tid)
                if entry and not is_entry_expired(entry) and not path.endswith("/E.aspx"):
                    store.increment_views(tid)
                print(f"[RESOLVE] TID={tid} ({entry['kind'] if entry else 'UNKNOWN'}) -> {entry['url'] if entry else 'NOT FOUND'}")
                if path.endswith("/E.aspx") and entry and not is_entry_expired(entry):
                    payload, _ = format_associated_payload(entry, host_header)
                    self.send_response(302)
                    self.send_header("Location", payload)
                    self.end_headers()
                    return
                xml_bytes = build_resolution_xml(entry, tid, host_header)
                self._send(200, xml_bytes, "application/xml; charset=utf-8")
                return

            self._send(404, b"Not Found", "text/plain")

    return AppTagHandler


def make_admin_handler(store: TagStore, admin_user: str, admin_pass: str):
    """Authenticated Web UI handler running on a separate port."""
    expected_token = base64.b64encode(f"{admin_user}:{admin_pass}".encode("utf-8")).decode("ascii")

    class AdminTagHandler(BaseHTTPRequestHandler):
        def _send(self, code: int, body: bytes, ctype: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _check_auth(self) -> bool:
            auth = self.headers.get("Authorization", "")
            if auth.startswith("Basic "):
                token = auth[6:].strip()
                if hmac.compare_digest(token, expected_token):
                    return True
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="Microsoft Tag Admin"')
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", "12")
            self.end_headers()
            self.wfile.write(b"Unauthorized")
            return False

        def do_GET(self) -> None:
            if not self._check_auth():
                return
            path = urllib.parse.urlparse(self.path).path

            if path == "/":
                self._send(200, ADMIN_HTML.encode("utf-8"), "text/html; charset=utf-8")
                return

            if path == "/api/links":
                self._send(200, json.dumps(store.list_links()).encode("utf-8"), "application/json")
                return

            m_svg = re.fullmatch(r"/api/hccb/(\d{5})_(\d{10})\.svg", path)
            if m_svg:
                svg = render_hccb_svg(int(m_svg.group(1)), int(m_svg.group(2)))
                self._send(200, svg.encode("utf-8"), "image/svg+xml")
                return

            m_icon = re.fullmatch(r"/api/icon/(\d{5})_(\d{10})\.png", path)
            if m_icon:
                png = render_hccb_icon_png(int(m_icon.group(1)), int(m_icon.group(2)))
                self._send(200, png, "image/png")
                return

            self._send(404, b"Not Found", "text/plain")

        def do_POST(self) -> None:
            if not self._check_auth():
                return
            if self.path == "/api/links":
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                entry = store.add_link(
                    body.get("title", ""),
                    body.get("url", ""),
                    body.get("kind", "Redirection"),
                    prefix=body.get("prefix"),
                    code=body.get("code"),
                    expires_at=body.get("expires_at"),
                )
                self._send(201, json.dumps(entry).encode("utf-8"), "application/json")
                return

            m_feat = re.fullmatch(r"/api/links/(\d{5}_\d{10})/featured", self.path)
            if m_feat:
                ok, msg = store.toggle_featured(m_feat.group(1))
                self._send(200, json.dumps({"ok": ok, "message": msg}).encode("utf-8"), "application/json")
                return

            self._send(404, b"Not Found", "text/plain")

        def do_DELETE(self) -> None:
            if not self._check_auth():
                return
            if self.path.startswith("/api/links/"):
                tid = self.path.split("/")[-1]
                ok = store.delete_link(tid)
                self._send(200 if ok else 404, json.dumps({"deleted": ok}).encode("utf-8"), "application/json")
                return
            self._send(404, b"Not Found", "text/plain")

    return AdminTagHandler


def make_handler(store: TagStore):
    """Backward-compatible alias returning the public AppTagHandler."""
    return make_app_handler(store)


def main() -> None:
    parser = argparse.ArgumentParser(description="Microsoft Tag Replacement Resolution Server")
    parser.add_argument("--host", default="0.0.0.0", help="Bind host for the app resolution server")
    parser.add_argument("--port", type=int, default=516, help="Port for the app resolution server (default: 516)")
    parser.add_argument("--admin-host", default="0.0.0.0", help="Bind host for the Web UI (default: 0.0.0.0)")
    parser.add_argument("--admin-port", type=int, default=517, help="Separate port for the Web UI (default: 517)")
    parser.add_argument("--user", default=os.environ.get("TAG_ADMIN_USER", "admin"), help="Basic Auth username (default: admin)")
    parser.add_argument("--password", default=os.environ.get("TAG_ADMIN_PASS", "tagadmin"), help="Basic Auth password (default: tagadmin)")
    parser.add_argument("--db", default="tag_links.json", help="JSON database path")
    args = parser.parse_args()

    if args.admin_port == args.port:
        raise SystemExit("Error: --admin-port must be different from --port.")

    store = TagStore(Path(args.db))
    app_server = ThreadingHTTPServer((args.host, args.port), make_app_handler(store))
    admin_server = ThreadingHTTPServer((args.admin_host, args.admin_port), make_admin_handler(store, args.user, args.password))

    threading.Thread(target=admin_server.serve_forever, daemon=True).start()

    display_admin = "127.0.0.1" if args.admin_host == "0.0.0.0" else args.admin_host
    print(f"Microsoft Tag Resolution Server listening on http://{args.host}:{args.port}")
    print(f"Web interface launched at http://{display_admin}:{args.admin_port}/ (Basic Auth user: {args.user})")
    app_server.serve_forever()


if __name__ == "__main__":
    main()