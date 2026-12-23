#!/bin/sh
#
# PROJECT:     Orosi NTFS library tests
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     Free an extension record its base does not use, and keep one the base cannot do without
#
set -eu

driver=$1
mkntfs=$2
ntfscp=$3
ntfscat=$4

workdir=$(mktemp -d "${TMPDIR:-/tmp}/ntfslib-staleext.XXXXXX")
trap 'rm -rf "$workdir"' EXIT HUP INT TERM

python3 -I -c 'import sys; sys.stdout.buffer.write(b"b" * 16384)' >"$workdir/b.bin"
python3 -I -c 'import sys; sys.stdout.buffer.write(b"c" * 8192)' >"$workdir/c.bin"
for mode in stale needed gone; do
    truncate -s 32M "$workdir/$mode"
    "$mkntfs" -F -Q -q -c 4096 -L STALE "$workdir/$mode"
    "$ntfscp" -f -q "$workdir/$mode" "$workdir/b.bin" /b.bin
    "$ntfscp" -f -q "$workdir/$mode" "$workdir/c.bin" /c.bin
done

# The record of c.bin becomes an extension of b.bin that shares its clusters.
cat >"$workdir/plant.py" <<'EOF'
import struct
import sys

image, mode = sys.argv[1:]
with open(image, 'r+b') as f:
    data = bytearray(f.read())
    found = {}
    for off in range(0, len(data) - 1024, 1024):
        if data[off:off + 4] != b'FILE':
            continue
        r = bytearray(data[off:off + 1024])
        usa, count = struct.unpack_from('<HH', r, 4)
        for i in range(1, count):
            r[i * 512 - 2:i * 512] = r[usa + 2 * i:usa + 2 * i + 2]
        pos = struct.unpack_from('<H', r, 0x14)[0]
        name, stream = None, None
        while True:
            kind, length = struct.unpack_from('<II', r, pos)
            if kind == 0xFFFFFFFF or length == 0:
                break
            if kind == 0x30:
                value = pos + struct.unpack_from('<H', r, pos + 20)[0]
                name = r[value + 66:value + 66 + 2 * r[value + 64]].decode('utf-16le')
            if kind == 0x80:
                stream = (pos, length)
            pos += length
        if name in ('b.bin', 'c.bin'):
            found[name] = (off, r, stream)

    boff, b, (bpos, blen) = found['b.bin']
    coff, c, _ = found['c.bin']
    number = struct.unpack_from('<I', b, 0x2C)[0]
    sequence = struct.unpack_from('<H', b, 0x10)[0]
    if mode == 'gone':
        sequence += 1
    struct.pack_into('<Q', c, 0x20, number | sequence << 48)
    first = struct.unpack_from('<H', c, 0x14)[0]
    c[first:first + blen] = b[bpos:bpos + blen]
    struct.pack_into('<II', c, first + blen, 0xFFFFFFFF, 0)
    struct.pack_into('<I', c, 0x18, first + blen + 8)
    if mode == 'needed':
        struct.pack_into('<II', b, bpos, 0xFFFFFFFF, 0)
        struct.pack_into('<I', b, 0x18, bpos + 8)

    for off, r in ((boff, b), (coff, c)):
        usa, count = struct.unpack_from('<HH', r, 4)
        for i in range(1, count):
            r[usa + 2 * i:usa + 2 * i + 2] = r[i * 512 - 2:i * 512]
            r[i * 512 - 2:i * 512] = r[usa:usa + 2]
        f.seek(off)
        f.write(r)
    print(struct.unpack_from('<I', c, 0x2C)[0])
EOF

for mode in stale gone; do
    number=$(python3 -I "$workdir/plant.py" "$workdir/$mode" "$mode")
    if "$driver" --check "$workdir/$mode" >"$workdir/before.txt"; then
        exit 1
    fi
    "$driver" --check "$workdir/$mode" --fix >"$workdir/fix.txt" || true
    grep -q "^event 15 $(printf %x "$number") " "$workdir/fix.txt"
    "$driver" --check "$workdir/$mode" >"$workdir/after.txt"
    "$ntfscat" "$workdir/$mode" /b.bin | cmp - "$workdir/b.bin"
done

# b.bin has no data without the record, so the check must not free it.
python3 -I "$workdir/plant.py" "$workdir/needed" needed >/dev/null
"$driver" --check "$workdir/needed" --fix >"$workdir/fix.txt" || true
if grep -q '^event 15 ' "$workdir/fix.txt"; then
    exit 1
fi
