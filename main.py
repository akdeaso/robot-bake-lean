"""Entry gambar: robot kecil mengimbangi sourdough miringnya.

Rotinya miring ke kiri, robotnya miring ke kanan, satu roda
terangkat, cetakan tangan tepung menempel di celemeknya.
Program ini memeriksa PNG yang dikirim lalu menyalinnya utuh
ke direktori keluaran harness.
"""

import hashlib
import os
import struct
import sys
import zlib
from pathlib import Path

SIGNATURE = bytes([137, 80, 78, 71, 13, 10, 26, 10])
LIMIT_BYTES = 1024 * 1024
EXPECTED_SIDE = 1024
NAME = "entry.png"


class BadEntry(RuntimeError):
    """PNG tidak memenuhi gerbang kontes."""


def read_chunks(blob):
    """Hasilkan (tipe, data) tiap chunk sambil memeriksa CRC."""
    if not blob.startswith(SIGNATURE):
        raise BadEntry("signature PNG tidak ditemukan")
    cursor = len(SIGNATURE)
    while cursor < len(blob):
        if cursor + 8 > len(blob):
            raise BadEntry("kepala chunk terpotong")
        length = struct.unpack_from(">I", blob, cursor)[0]
        kind = blob[cursor + 4:cursor + 8]
        start = cursor + 8
        stop = start + length
        if stop + 4 > len(blob):
            raise BadEntry("isi chunk melampaui berkas")
        payload = blob[start:stop]
        stored = struct.unpack_from(">I", blob, stop)[0]
        actual = zlib.crc32(kind + payload) & 0xFFFFFFFF
        if stored != actual:
            raise BadEntry(f"CRC chunk {kind!r} rusak")
        yield kind, payload
        cursor = stop + 4
        if kind == b"IEND":
            break
    if cursor != len(blob):
        raise BadEntry("byte liar setelah IEND")


def inspect(blob):
    """Pastikan ukuran berkas, dimensi persegi, dan IDAT ada."""
    if len(blob) > LIMIT_BYTES:
        raise BadEntry(f"berkas {len(blob)} byte melewati 1 MiB")
    width = height = None
    saw_pixels = False
    saw_end = False
    for kind, payload in read_chunks(blob):
        if kind == b"IHDR":
            width, height = struct.unpack_from(">II", payload, 0)
        elif kind == b"IDAT":
            saw_pixels = True
        elif kind == b"IEND":
            saw_end = True
    if width != EXPECTED_SIDE or height != EXPECTED_SIDE:
        raise BadEntry(f"dimensi {width}x{height}, harus 1024x1024")
    if not saw_pixels:
        raise BadEntry("tidak ada data piksel IDAT")
    if not saw_end:
        raise BadEntry("tidak ada penutup IEND")
    return width, height


def deliver(source, folder):
    """Validasi, salin atomik, lalu cocokkan sidik jarinya."""
    blob = source.read_bytes()
    width, height = inspect(blob)
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / NAME
    temporary = folder / (NAME + ".tmp")
    temporary.write_bytes(blob)
    os.replace(temporary, target)
    before = hashlib.sha256(blob).hexdigest()
    after = hashlib.sha256(target.read_bytes()).hexdigest()
    if before != after:
        raise BadEntry("salinan berubah di tengah jalan")
    return target, len(blob), width, height, before[:12]


def run():
    """Jalankan penyalinan; 0 bila sukses, 1 bila ditolak."""
    here = Path(__file__).resolve().parent
    folder = Path(os.getenv("MAKEFUN_OUTPUT_DIR", "/output"))
    try:
        target, size, width, height, digest = deliver(here / NAME, folder)
    except (BadEntry, OSError) as problem:
        print(f"gagal: {problem}", file=sys.stderr)
        return 1
    # Satu baris ringkas cukup untuk log harness.
    print(f"{target} siap: {size} byte, {width}x{height}, sha {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(run())
