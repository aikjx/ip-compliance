"""Validated operator inputs and comparison against a local reference collection."""

import hashlib
import json
import os
import re
import stat
from pathlib import Path, PurePosixPath

from . import assets

HEX64 = re.compile(r"[0-9a-f]{64}\Z")
MAX_CONTROL = 32 * 1024 * 1024
LINK_FLAG = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


def is_link(info):
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & LINK_FLAG)


def regular_bytes(path, limit, *, prefix=False):
    original = path.lstat()
    if is_link(original) or not stat.S_ISREG(original.st_mode):
        raise ValueError("文件不是可读取的普通文件")
    if not prefix and original.st_size > limit:
        raise ValueError("文件超过读取上限")
    try:
        descriptor = os.open(str(path), os.O_RDONLY | getattr(os, "O_BINARY", 0)
                             | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(descriptor, "rb") as handle:
            before = os.fstat(handle.fileno())
            if not stat.S_ISREG(before.st_mode) or not os.path.samestat(original, before):
                raise ValueError("文件在读取前发生变化")
            data = handle.read(limit if prefix else limit + 1)
            after = os.fstat(handle.fileno())
    except OSError:
        raise
    expected = min(limit, after.st_size) if prefix else after.st_size
    if len(data) > limit or before.st_mtime_ns != after.st_mtime_ns or before.st_size != after.st_size or len(data) != expected:
        raise ValueError("文件超过读取上限或在读取中被修改")
    return data


def json_file(path):
    data = regular_bytes(Path(path), MAX_CONTROL)
    return json.loads(data.decode("utf-8-sig")), hashlib.sha256(data).hexdigest()


def decode(data):
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16")
    if b"\x00" in data:
        raise UnicodeError("包含二进制数据")
    return data.decode("utf-8-sig")


def validate_rows(document, key, limit):
    if not isinstance(document, dict) or document.get("schema_version") != 1:
        raise ValueError("控制文件 schema_version 必须为 1")
    rows = document.get(key)
    if not isinstance(rows, list) or len(rows) > limit or any(not isinstance(row, dict) for row in rows):
        raise ValueError("控制文件的记录列表无效")
    return rows


def required_text(row, key, length=250):
    candidate = row.get(key)
    if not isinstance(candidate, str) or not candidate.strip() or len(candidate) > length or not candidate.isprintable():
        raise ValueError("控制文件的 " + key + " 字段无效")
    return candidate.strip()


def plain_path(candidate):
    if not isinstance(candidate, str) or not candidate or "\\" in candidate or ":" in candidate:
        raise ValueError("需要安全的项目相对路径")
    path = PurePosixPath(candidate)
    if path.is_absolute() or ".." in path.parts or not path.parts or str(path) != candidate:
        raise ValueError("需要规范的项目相对路径")
    return path


def build_reference(manifest_path):
    document, _ = json_file(manifest_path)
    root = manifest_path.parent.resolve(strict=True)
    output = []
    for item in validate_rows(document, "entries", 200):
        path = plain_path(required_text(item, "path", 500))
        full = root
        for part in path.parts:
            full = full / part
            if is_link(full.lstat()):
                raise ValueError("参考文件路径包含链接")
        data = regular_bytes(full, 20 * 1024 * 1024)
        kind = assets.category(str(path))
        row = {"name": required_text(item, "name"), "evidence": required_text(item, "evidence", 500),
               "sha256": hashlib.sha256(data).hexdigest()}
        if kind in {"code", "architecture"}:
            row["text"] = sorted(assets.text_sketch(decode(data))) if len(data) <= assets.MAX_TEXT_FINGERPRINT else []
        if path.suffix.lower() in assets.RASTER and assets.Image:
            digest = assets.image_hash(data)
            if digest:
                row["image"] = digest
        output.append(row)
    if not output:
        raise ValueError("至少提供一个参考文件")
    return {"schema_version": 1, "entries": output}


class References:
    def __init__(self, rows):
        self.exact = {}
        self.text = []
        self.visual = []
        for row in rows:
            address = required_text(row, "name") + " | " + required_text(row, "evidence", 500)
            checksum = required_text(row, "sha256")
            if not HEX64.fullmatch(checksum):
                raise ValueError("参考库中的 SHA-256 无效")
            self.exact.setdefault(checksum, []).append(address)
            tokens = row.get("text", [])
            if not isinstance(tokens, list) or len(tokens) > 512 or any(not isinstance(token, str) or not re.fullmatch("[0-9a-f]{16}", token) for token in tokens):
                raise ValueError("参考库中的文本指纹无效")
            if tokens:
                self.text.append((set(tokens), address, checksum))
            if "image" in row:
                digest = required_text(row, "image")
                if not re.fullmatch("[0-9a-f]{16}", digest):
                    raise ValueError("参考库中的图片指纹无效")
                self.visual.append((int(digest, 16), address, checksum))

    def matches(self, path, checksum, data, content):
        for address in self.exact.get(checksum, []):
            yield "REFERENCE_EXACT", address + " | SHA-256 相同", checksum
        if self.text and len(data) <= assets.MAX_TEXT_FINGERPRINT and assets.category(path) in {"code", "architecture"}:
            tokens = assets.text_sketch(content)
            if tokens:
                for candidate, address, reference_hash in self.text:
                    if checksum == reference_hash:
                        continue
                    ratio = len(tokens & candidate) / len(tokens | candidate)
                    if ratio >= 0.82:
                        yield "REFERENCE_TEXT", address + " | 文本指纹相似度 {:.0%}".format(ratio), reference_hash
        if self.visual and PurePosixPath(path).suffix.lower() in assets.RASTER:
            signature = assets.image_hash(data)
            if signature:
                numeric = int(signature, 16)
                for candidate, address, reference_hash in self.visual:
                    distance = bin(numeric ^ candidate).count("1")
                    if checksum != reference_hash and distance <= 5:
                        yield "REFERENCE_IMAGE", address + " | 图片指纹距离 {}/64".format(distance), reference_hash
