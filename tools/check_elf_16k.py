#!/usr/bin/env python3
"""Pure-Python ELF64 little-endian 16 KiB PT_LOAD alignment verifier (Android 15/16 ready)."""

import argparse
import json
import pathlib
import struct
import sys
from typing import Any, Dict, List

ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
PT_LOAD = 1
ELF64_EHDR_SIZE = 64
ELF64_PHDR_MIN_SIZE = 56
DEFAULT_PAGE_SIZE = 16384


def check_elf_bytes(data: bytes, label: str = "<bytes>", page_size: int = DEFAULT_PAGE_SIZE) -> Dict[str, Any]:
    """Parse ELF64 LE program headers and verify all PT_LOAD segments satisfy 16 KiB alignment."""
    errors: List[str] = []
    segments: List[Dict[str, Any]] = []
    result: Dict[str, Any] = {
        "file": label,
        "ok": False,
        "page_size": page_size,
        "e_machine": None,
        "pt_load_count": 0,
        "segments": segments,
        "errors": errors,
    }

    if page_size <= 0 or (page_size & (page_size - 1)) != 0:
        errors.append(f"invalid page_size {page_size}: must be a positive power of two")
        return result

    if len(data) < ELF64_EHDR_SIZE:
        errors.append(f"file too small for ELF64 header ({len(data)} bytes)")
        return result

    if data[:4] != ELF_MAGIC:
        errors.append("invalid ELF magic")
        return result

    ei_class = data[4]
    ei_data = data[5]
    if ei_class != ELFCLASS64:
        errors.append(f"unsupported ELF class {ei_class} (expected ELFCLASS64={ELFCLASS64})")
        return result
    if ei_data != ELFDATA2LSB:
        errors.append(f"unsupported ELF endianness {ei_data} (expected ELFDATA2LSB={ELFDATA2LSB})")
        return result

    e_machine = struct.unpack_from("<H", data, 18)[0]
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    result["e_machine"] = e_machine

    if e_phnum == 0:
        errors.append("ELF has zero program headers (e_phnum=0)")
        return result
    if e_phentsize < ELF64_PHDR_MIN_SIZE:
        errors.append(f"invalid e_phentsize {e_phentsize} (expected >= {ELF64_PHDR_MIN_SIZE})")
        return result

    ph_end = e_phoff + e_phnum * e_phentsize
    if e_phoff > len(data) or ph_end > len(data):
        errors.append(
            f"program header table out of bounds (e_phoff={e_phoff}, e_phnum={e_phnum}, "
            f"e_phentsize={e_phentsize}, file_size={len(data)})"
        )
        return result

    for idx in range(e_phnum):
        off = e_phoff + idx * e_phentsize
        p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(
            "<IIQQQQQQ", data, off
        )
        if p_type != PT_LOAD:
            continue

        align_ok = p_align >= page_size and (p_align % page_size == 0)
        congruent_ok = (p_vaddr % page_size) == (p_offset % page_size)
        seg_ok = align_ok and congruent_ok

        segments.append(
            {
                "index": idx,
                "p_flags": p_flags,
                "p_offset": p_offset,
                "p_vaddr": p_vaddr,
                "p_filesz": p_filesz,
                "p_memsz": p_memsz,
                "p_align": p_align,
                "align_ok": align_ok,
                "congruent_ok": congruent_ok,
                "ok": seg_ok,
            }
        )
        if not align_ok:
            errors.append(
                f"PT_LOAD[{idx}] p_align=0x{p_align:x} ({p_align}) < {page_size} or not aligned to {page_size}"
            )
        if not congruent_ok:
            errors.append(
                f"PT_LOAD[{idx}] p_vaddr=0x{p_vaddr:x} (mod {page_size}=0x{p_vaddr % page_size:x}) != "
                f"p_offset=0x{p_offset:x} (mod {page_size}=0x{p_offset % page_size:x})"
            )

    result["pt_load_count"] = len(segments)
    if not segments:
        errors.append("ELF contains no PT_LOAD segments")
        return result

    result["ok"] = len(errors) == 0
    return result


def check_elf_file(path: pathlib.Path, page_size: int = DEFAULT_PAGE_SIZE) -> Dict[str, Any]:
    """Read an ELF64 file from disk and verify 16 KiB PT_LOAD alignment."""
    p = pathlib.Path(path)
    if not p.is_file():
        return {
            "file": str(p),
            "ok": False,
            "page_size": page_size,
            "e_machine": None,
            "pt_load_count": 0,
            "segments": [],
            "errors": [f"file not found: {p}"],
        }
    return check_elf_bytes(p.read_bytes(), label=str(p), page_size=page_size)


def assert_elf_16k(path: pathlib.Path, page_size: int = DEFAULT_PAGE_SIZE) -> Dict[str, Any]:
    """Verify an ELF64 binary meets 16 KiB PT_LOAD alignment or raise AssertionError."""
    res = check_elf_file(path, page_size=page_size)
    if not res["ok"]:
        raise AssertionError(f"16 KiB ELF alignment check failed for {path}: {'; '.join(res['errors'])}")
    return res


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Verify ELF64 PT_LOAD segments satisfy 16 KiB page alignment")
    p.add_argument("files", nargs="+", type=pathlib.Path, help="ELF64 binary file(s) to check")
    p.add_argument("--page-size", type=int, default=DEFAULT_PAGE_SIZE, help="Required alignment in bytes (default: 16384)")
    p.add_argument("--json", action="store_true", help="Emit structured JSON report")
    args = p.parse_args(argv)

    results = [check_elf_file(f, page_size=args.page_size) for f in args.files]
    all_ok = all(r["ok"] for r in results)

    if args.json:
        print(json.dumps({"ok": all_ok, "page_size": args.page_size, "results": results}, indent=2))
    else:
        for r in results:
            if r["ok"]:
                aligns = ", ".join(f"0x{s['p_align']:x}" for s in r["segments"])
                print(f"[PASS] {r['file']}: {r['pt_load_count']} PT_LOAD segment(s) >= {args.page_size}B (p_align=[{aligns}])")
            else:
                print(f"[FAIL] {r['file']}: {'; '.join(r['errors'])}", file=sys.stderr)

    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
