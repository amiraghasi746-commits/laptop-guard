"""Generate assets/guard.ico (32x32, 32-bit) without Pillow. Run once: python scripts/make_icon.py"""

from __future__ import annotations

import struct
from pathlib import Path

SIZE = 32
OUT = Path(__file__).resolve().parent.parent / "assets" / "guard.ico"


def pixel(x: int, y: int) -> tuple[int, int, int, int]:
    cx, cy = SIZE / 2 - 0.5, SIZE / 2 - 0.5
    dist = ((x - cx) ** 2 + (y - cy) ** 2) ** 0.5
    if 11 <= dist <= 15:
        return (46, 204, 113, 255)          # ring
    if dist < 6:
        return (30, 30, 30, 255)            # lens
    if dist < 7.5:
        return (255, 255, 255, 255)
    return (0, 0, 0, 0)


def main() -> None:
    rows = b""
    for y in range(SIZE - 1, -1, -1):
        for x in range(SIZE):
            b, g, r, a = pixel(x, y)
            rows += bytes((b, g, r, a))
    mask_row = ((SIZE + 31) // 32) * 4
    xor = rows
    and_mask = b"\x00" * (mask_row * SIZE)

    header = struct.pack("<HHH", 0, 1, 1)
    entry = struct.pack("<BBBBHHII", SIZE, SIZE, 0, 0, 1, 32, len(xor) + len(and_mask), 22)
    bitmap = struct.pack("<IiiHHIIiiII", 40, SIZE, SIZE * 2, 1, 32, 0,
                         len(xor) + len(and_mask), 0, 0, 0, 0)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_bytes(header + entry + bitmap + xor + and_mask)
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
