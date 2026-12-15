"""Regenerate Finder's embedded PNGs with the Python standard library."""
from pathlib import Path
import math, struct, zlib

def png(filename, n, draw):
    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data))
    raw = bytearray()
    for y in range(n):
        raw.append(0)
        for x in range(n):
            raw.extend(draw((x + .5) / n, (y + .5) / n))
    filename.write_bytes(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR",struct.pack(">IIBBBBB",n,n,8,6,0,0,0)) +
                         chunk(b"IDAT",zlib.compress(bytes(raw),9)) + chunk(b"IEND",b""))

def dot(x, y):
    return (228, 153, 25, 255 if math.hypot(x-.5, y-.5) < .44 else 0)

def line_dist(x, y, a, b):
    u, v = b[0]-a[0], b[1]-a[1]
    t = min(1, max(0, ((x-a[0])*u + (y-a[1])*v) / (u*u+v*v)))
    return math.hypot(a[0]+t*u-x, a[1]+t*v-y)

points = [(0.21, .51), (.37, .51), (.44, .35), (.55, .67), (.64, .47), (.79, .47)]
def logo(x, y):
    d = math.hypot(max(abs(x-.5)-.31, 0), max(abs(y-.5)-.31, 0))
    edge = max(0, min(1, (.15 - d)*256))
    wave = min(line_dist(x, y, a, b) for a,b in zip(points, points[1:]))
    mix = max(0, min(1, (.026-wave)*256))
    bg = (int(17+22*y), int(56+35*y), int(123+55*y))
    fg = (201, 247, 253)
    return tuple(int((1-mix)*p+mix*q) for p,q in zip(bg,fg)) + (round(edge*255),)

root = Path(__file__).parent
png(root / "logo.png", 256, logo)
png(root / "dot.png", 128, dot)
