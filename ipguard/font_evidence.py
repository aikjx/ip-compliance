"""Bounded font family and embedded-font evidence."""

import io
import re
import struct
import unicodedata
from pathlib import PurePosixPath
from zipfile import BadZipFile, ZipFile

SFNT = {b"\x00\x01\x00\x00", b"OTTO", b"true", b"typ1"}
OFFICE = {".docx", ".docm", ".pptx", ".pptm", ".xlsx", ".xlsm"}
DOCUMENTS = OFFICE | {".pdf"}
OFFICE_FONT = re.compile(r"(?:word|ppt|xl)/fonts/[^/]+", re.I)
PDF_FONT_STREAM = re.compile(rb"/FontFile[23]?\s+\d+\s+\d+\s+R\b")
WINDOWS_FONTS = "https://learn.microsoft.com/en-us/typography/fonts/font-faq"
APPLE_FONTS = "https://support.apple.com/en-euro/127491"

SYSTEM_FAMILIES = {
    "Arial": ("arial",), "Calibri": ("calibri",), "Cambria": ("cambria",),
    "Consolas": ("consolas",), "Segoe UI": ("segoeui", "segoe ui"),
    "Times New Roman": ("times new roman",),
    "Microsoft YaHei": ("microsoft yahei", "microsoft yahei ui", "微软雅黑", "msyh", "msyhl", "msyhbd"),
    "Microsoft JhengHei": ("microsoft jhenghei", "microsoft jhenghei ui", "微軟正黑體", "msjh"),
    "SimSun": ("simsun", "nsimsun", "宋体", "新宋体"), "SimHei": ("simhei", "黑体"),
    "KaiTi": ("kaiti", "楷体", "simkai"), "FangSong": ("fangsong", "仿宋", "simfang"),
    "PingFang": ("pingfang", "pingfang sc", "pingfang tc", "pingfang hk", "pingfang mo", "苹方", "蘋方"),
    "Helvetica Neue": ("helvetica neue", "helveticaneue"),
}
FAMILY_LOOKUP = {alias: family for family, aliases in SYSTEM_FAMILIES.items() for alias in aliases}
GENERIC = set("serif sans-serif monospace cursive fantasy system-ui ui-serif ui-sans-serif ui-monospace ui-rounded "
              "emoji math fangsong inherit initial unset revert revert-layer -apple-system blinkmacsystemfont".split())
STYLE_DECLARATION = re.compile(
    r"""(?ix)(?:\bfont-family\s*:\s*([^;{}<>\r\n]{1,300})
    |\bfont-?family\s*=\s*["']([^"'\r\n]{1,300})["']
    |\bfontFamily\s*:\s*["']([^"'\r\n]{1,300})["']
    |\bfont\s*:\s*[^;{}<>\r\n]{0,75}?\b\d+(?:\.\d+)?(?:px|pt|em|rem|vw|vh)\s+
       ([^;{}<>\r\n]{1,300}))""")
LOCAL_FACE = re.compile(r"""(?i)\blocal\(\s*["']?([^"'()\r\n]{1,100})["']?\s*\)""")


def has_sfnt_signature(data):
    if len(data) < 12:
        return False
    signature = data[:4]
    if signature in SFNT:
        return 1 <= struct.unpack_from(">H", data, 4)[0] <= 256
    if signature == b"ttcf":
        version, count = struct.unpack_from(">II", data, 4)
        return version in {0x10000, 0x20000} and count > 0
    return signature in {b"wOFF", b"wOF2"} and data[4:8] in SFNT | {b"ttcf"}


def basic_faces(data):
    """Read SFNT/TTC OS/2 embedding bits without unpacking font tables."""
    if not has_sfnt_signature(data) or data[:4] not in SFNT | {b"ttcf"}:
        return []
    offsets = (0,)
    if data[:4] == b"ttcf":
        count = struct.unpack_from(">I", data, 8)[0]
        if not 1 <= count <= 32 or len(data) < 12 + 4 * count:
            return []
        offsets = struct.unpack_from(">" + "I" * count, data, 12)
    result = []
    for offset in offsets:
        if offset + 12 > len(data) or data[offset:offset + 4] not in SFNT:
            return []
        count = struct.unpack_from(">H", data, offset + 4)[0]
        start = offset + 12
        end = start + count * 16
        if not 1 <= count <= 256 or end > len(data):
            return []
        version = flags = None
        for table in range(start, end, 16):
            if data[table:table + 4] == b"OS/2":
                position, length = struct.unpack_from(">II", data, table + 8)
                if length < 10 or position + length > len(data):
                    return []
                version = struct.unpack_from(">H", data, position)[0]
                flags = struct.unpack_from(">H", data, position + 8)[0]
                break
        result.append(dict(family="", license="", license_url="", postscript="", version="", manufacturer="",
                           embedding_flags=flags, os2_version=version))
    return result


def normalize_family(value):
    return " ".join(unicodedata.normalize("NFKC", value).casefold().split())


def system_family(value, filename=False):
    key = normalize_family(value)
    if key in FAMILY_LOOKUP and (filename or key != "fangsong"):
        family = FAMILY_LOOKUP[key]
        return family, APPLE_FONTS if family in {"PingFang", "Helvetica Neue"} else WINDOWS_FONTS
    return "", ""


def style_families(line):
    for pattern in (STYLE_DECLARATION, LOCAL_FACE):
        for match in pattern.finditer(line):
            value = next(part for part in match.groups() if part is not None)
            for part in value.split(","):
                family = part.strip().strip("\"'")
                key = normalize_family(family)
                known, source = system_family(family)
                if key and (key not in GENERIC or known) and re.fullmatch(r"[\w .-]{1,100}", family):
                    yield key, family, known, source


def document_fonts(label, data):
    extension = PurePosixPath(label).suffix.lower()
    if extension == ".pdf":
        if b"%PDF-" not in data[:1024]:
            return "PDF 文件头未识别，无法检查字体流", True
        return ("PDF 出现可见的 FontFile 字体流引用", False) if PDF_FONT_STREAM.search(data) else ("", False)
    try:
        with ZipFile(io.BytesIO(data)) as document:
            members = document.namelist()
            if len(members) > 5000:
                return "文档 ZIP 条目超过检查上限", True
            embedded = sum(bool(OFFICE_FONT.fullmatch(name)) for name in members)
            return (f"Office 文档含 {embedded} 个字体条目", False) if embedded else ("", False)
    except (BadZipFile, OSError, ValueError):
        return "Office 文档容器未能解析，无法核查字体条目", True
