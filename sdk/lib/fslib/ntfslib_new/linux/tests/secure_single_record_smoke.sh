#!/bin/sh
# $Secure keeps $SDS in its base record while the descriptor stream grows run
# by run, and already has it there as formatted: no $ATTRIBUTE_LIST on MFT
# record 9. Windows 11 26100.10251 fails the mount of a volume whose $SDS sits in
# an extension record (error 0xc0000102, Ntfs event 55 on file reference
# 0x9000000000009) until it has rewritten record 9 itself.
set -eu

driver=$1
ntfsfix=$2

command -v python3 >/dev/null 2>&1 || exit 77

workdir=$(mktemp -d "${TMPDIR:-/tmp}/ntfslib-secure1.XXXXXX")
trap 'rm -rf "$workdir"' EXIT HUP INT TERM
image="$workdir/secure.ntfs"

# Record 9 must hold $SDS itself and carry no $ATTRIBUTE_LIST; $2 is the least
# number of $SDS runs the caller expects.
check_secure_record()
{
python3 - "$1" "$2" <<'PYEOF'
import struct
import sys

image = open(sys.argv[1], "rb")
boot = image.read(512)
bytes_per_sector, sectors_per_cluster = struct.unpack_from("<HB", boot, 11)
cluster = bytes_per_sector * sectors_per_cluster
mft_lcn = struct.unpack_from("<Q", boot, 48)[0]
size_code = struct.unpack_from("<b", boot, 64)[0]
record_size = 1 << -size_code if size_code < 0 else size_code * cluster

image.seek(mft_lcn * cluster + 9 * record_size)
record = bytearray(image.read(record_size))
assert record[:4] == b"FILE", "record 9 is not a file record"
usa_offset, usa_count = struct.unpack_from("<HH", record, 4)
for sector in range(1, usa_count):
    end = sector * 512
    record[end - 2:end] = record[usa_offset + 2 * sector:usa_offset + 2 * sector + 2]

offset = struct.unpack_from("<H", record, 20)[0]
types = []
sds_runs = 0
sds_size = 0
while True:
    kind, length = struct.unpack_from("<II", record, offset)
    if kind == 0xFFFFFFFF:
        break
    name_length, name_offset = struct.unpack_from("<BH", record, offset + 9)
    name = record[offset + name_offset:offset + name_offset + 2 * name_length].decode("utf-16le")
    types.append((kind, name))
    if kind == 0x80 and name == "$SDS":
        assert record[offset + 8] == 1, "$SDS is resident"
        sds_size = struct.unpack_from("<Q", record, offset + 48)[0]
        runs = struct.unpack_from("<H", record, offset + 32)[0]
        position = offset + runs
        while record[position]:
            position += 1 + (record[position] & 15) + (record[position] >> 4)
            sds_runs += 1
    offset += length

if any(kind == 0x20 for kind, _ in types):
    raise SystemExit("$Secure carries an $ATTRIBUTE_LIST: %r" % types)
if (0x80, "$SDS") not in types:
    raise SystemExit("$SDS is not in the base record of $Secure: %r" % types)
if sds_runs < int(sys.argv[2]):
    raise SystemExit("the test did not fragment $SDS (%d runs, %d bytes)" %
                     (sds_runs, sds_size))
print("$Secure: one record, $SDS %d bytes in %d runs" % (sds_size, sds_runs))
PYEOF
}

truncate -s 64M "$image"
"$driver" --format "$image" 131072 0 8 SECURE1 >/dev/null
# As formatted, before anything is written.
check_secure_record "$image" 1
"$driver" --create-file "$image" /acl.txt >/dev/null
"$driver" --create-file "$image" /filler.bin >/dev/null
head -c 4096 /dev/zero > "$workdir/block.bin"

build_descriptor()
{
    python3 - "$1" "$2" <<'PYEOF'
import struct
import sys

def sid(*subs):
    return (struct.pack("<BB6B", 1, len(subs), 0, 0, 0, 0, 0, 5) +
            b"".join(struct.pack("<I", value) for value in subs))

owner = sid(32, 544)
group = sid(32, 545)
# A distinct account SID per call: every descriptor is new to $Secure.
user = sid(21, 1, 2, 3, 1000 + int(sys.argv[2]))
ace = struct.pack("<BBHI", 0, 0, 8 + len(user), 0x001200A9) + user
acl = struct.pack("<BBHHH", 2, 0, 8 + len(ace), 1, 0) + ace
dacl_off = 20
owner_off = dacl_off + len(acl)
group_off = owner_off + len(owner)
sd = (struct.pack("<BBHIIII", 1, 0, 0x8004,
                  owner_off, group_off, 0, dacl_off) +
      acl + owner + group)
sd += bytes((-len(sd)) % 4)
open(sys.argv[1], "wb").write(sd)
PYEOF
}

# Every new descriptor appends to $SDS; the filler takes the clusters behind
# it, so each $SDS extension is a new run and its mapping pairs keep growing.
index=0
while test "$index" -lt 160; do
    build_descriptor "$workdir/sd.bin" "$index"
    "$driver" --set-security "$image" /acl.txt "$workdir/sd.bin"
    "$driver" --write "$image" /filler.bin $((index * 4096)) \
        "$workdir/block.bin" >/dev/null
    index=$((index + 1))
done

"$driver" --security "$image" /acl.txt | cmp - "$workdir/sd.bin"

check_secure_record "$image" 3

"$driver" --check "$image" >/dev/null
"$ntfsfix" -n "$image" >/dev/null

echo "secure single record smoke passed"
