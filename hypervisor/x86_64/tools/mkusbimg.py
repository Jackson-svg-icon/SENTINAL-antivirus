#!/usr/bin/env python3
"""Build a GPT disk image with one EFI System Partition (FAT32) from an ESP
image produced by mformat/mcopy. Pure Python (struct + zlib), no external
partitioning tools needed.

Usage: mkusbimg.py ESP_IMAGE OUT_IMAGE [TOTAL_MIB]
"""
import struct
import sys
import uuid
import zlib

SECTOR = 512
ESP_TYPE_GUID = uuid.UUID("C12A7328-F81F-11D2-BA4B-00A0C93EC93B").bytes_le
PART_GUID = uuid.UUID("5e4e7a10-51a7-4c3e-9d5b-5e4e7a1051a7").bytes_le
DISK_GUID = uuid.UUID("5e4e7a10-51a7-4c3e-9d5b-5e4e7a1051a8").bytes_le
FIRST_LBA = 2048
ENTRY_COUNT = 128
ENTRY_SIZE = 128


def build_gpt_header(current_lba, backup_lba, first_usable, last_usable,
                     entries_lba, entries_crc):
    hdr = bytearray(92)
    hdr[0:8] = b"EFI PART"
    struct.pack_into("<I", hdr, 8, 0x00010000)
    struct.pack_into("<I", hdr, 12, 92)
    struct.pack_into("<I", hdr, 16, 0)  # header CRC placeholder
    struct.pack_into("<I", hdr, 20, 0)
    struct.pack_into("<Q", hdr, 24, current_lba)
    struct.pack_into("<Q", hdr, 32, backup_lba)
    struct.pack_into("<Q", hdr, 40, first_usable)
    struct.pack_into("<Q", hdr, 48, last_usable)
    hdr[56:72] = DISK_GUID
    struct.pack_into("<Q", hdr, 72, entries_lba)
    struct.pack_into("<I", hdr, 80, ENTRY_COUNT)
    struct.pack_into("<I", hdr, 84, ENTRY_SIZE)
    struct.pack_into("<I", hdr, 88, entries_crc)
    crc = zlib.crc32(hdr) & 0xFFFFFFFF
    struct.pack_into("<I", hdr, 16, crc)
    return bytes(hdr) + bytes(SECTOR - len(hdr))


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    esp_path, out_path = sys.argv[1], sys.argv[2]
    total_mib = int(sys.argv[3]) if len(sys.argv) > 3 else 32
    total_bytes = total_mib * 1024 * 1024
    total_sectors = total_bytes // SECTOR
    if total_sectors < 4096:
        raise SystemExit("disk image too small")

    esp = open(esp_path, "rb").read()
    if len(esp) % SECTOR:
        raise SystemExit("ESP image size is not a multiple of 512 bytes")
    part_sectors = len(esp) // SECTOR
    last_usable = total_sectors - 34  # 33 sectors backup GPT + 1 protective MBR
    if FIRST_LBA + part_sectors - 1 > last_usable:
        raise SystemExit("ESP image (%d sectors) does not fit in %d MiB disk" %
                         (part_sectors, total_mib))

    img = bytearray(total_bytes)
    # Protective MBR.
    struct.pack_into("<B3sB3sII", img, 446, 0x00, b"\x00\x02\x00", 0xEE,
                     b"\xff\xff\xff", 1, min(total_sectors - 1, 0xFFFFFFFF))
    img[510:512] = b"\x55\xaa"

    # Partition entry array.
    entries = bytearray(ENTRY_COUNT * ENTRY_SIZE)
    name = "SENTINEL".encode("utf-16le")
    struct.pack_into("<16s16sQQQ72s", entries, 0, ESP_TYPE_GUID, PART_GUID,
                     FIRST_LBA, FIRST_LBA + part_sectors - 1, 0, name)
    entries_crc = zlib.crc32(entries) & 0xFFFFFFFF

    # Primary GPT: LBA1 header, LBA2..33 entries.
    img[SECTOR:2 * SECTOR] = build_gpt_header(
        1, total_sectors - 1, 34, last_usable, 2, entries_crc)
    img[2 * SECTOR:34 * SECTOR] = entries
    # Backup GPT: entries at total-33, header at total-1.
    backup_entries_lba = total_sectors - 33
    img[backup_entries_lba * SECTOR:(backup_entries_lba + 32) * SECTOR] = entries
    img[(total_sectors - 1) * SECTOR:total_sectors * SECTOR] = build_gpt_header(
        total_sectors - 1, 1, 34, last_usable, backup_entries_lba, entries_crc)
    # ESP contents.
    img[FIRST_LBA * SECTOR:FIRST_LBA * SECTOR + len(esp)] = esp

    with open(out_path, "wb") as f:
        f.write(img)
    print("wrote %s: %d MiB, GPT, ESP LBA %d..%d (%d sectors)" %
          (out_path, total_mib, FIRST_LBA, FIRST_LBA + part_sectors - 1,
           part_sectors))
    return 0


if __name__ == "__main__":
    sys.exit(main())
