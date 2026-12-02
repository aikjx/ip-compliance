"""Extract advisory fingerprints and font evidence without executing project files."""

import hashlib
import io
import re
import struct
from pathlib import PurePosixPath

try:
    from PIL import Image, ImageOps
except ImportError:
    Image = ImageOps = None

try:
    from fontTools.ttLib import TTFont, TTCollection
except ImportError:
    TTFont = TTCollection = None

FONTS = {".ttf", ".otf", ".woff", ".woff2", ".ttc", ".otc", ".eot"}
IMAGES = {".png", ".jpg", ".jpeg", ".webp", ".avif", ".gif", ".svg", ".ico", ".bmp", ".tif", ".tiff", ".psd", ".ai", ".eps"}
RASTER = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".tif", ".tiff"}
MEDIA = {".mp3", ".wav", ".ogg", ".flac", ".mp4", ".webm", ".mov", ".m4a", ".aac"}
DATASETS = {".csv", ".tsv", ".parquet", ".arrow", ".jsonl", ".ipynb"}
MODELS = {".safetensors", ".onnx", ".gguf", ".tflite", ".pt", ".pth", ".ckpt", ".pkl", ".joblib"}
BINARIES = {".exe", ".dll", ".dylib", ".so", ".a", ".lib", ".jar", ".wasm", ".msi", ".apk", ".ipa", ".deb", ".rpm", ".bin"}
ARCHIVES = {".zip", ".tar", ".gz", ".tgz", ".xz", ".7z", ".rar", ".whl", ".nupkg", ".war", ".pack", ".iso", ".zst", ".bz2"}
CODE = {".py", ".rs", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".vue", ".go", ".java", ".kt", ".cs",
        ".c", ".cpp", ".h", ".hpp", ".sh", ".ps1", ".bat", ".rb", ".php", ".sql", ".swift", ".proto", ".lua", ".dart", ".r", ".scala"}
ARCHITECTURE = re.compile(r"(?:^|[/_. -])(?:architecture|design|adr|blueprint|架构|设计)(?:[/_. -]|$)", re.I)
BRAND = re.compile(r"(?:^|[/_. -])(?:logo|trademark|wordmark|brand|favicon|标志|商标)(?:[/_. -]|$)", re.I)
TOKEN = re.compile(r"\w+|[^\w\s]", re.UNICODE)
MAX_TEXT_FINGERPRINT = 320_000
MAX_IMAGE_PIXELS = 16_000_000


def category(path):
    name = PurePosixPath(path)
    ext = name.suffix.lower()
    if ext in FONTS:
        return "font"
    if ext in IMAGES:
        return "logo" if BRAND.search(path) else "image"
    if ext in MEDIA:
        return "media"
    if ext in MODELS:
        return "model"
    if ext in DATASETS:
        return "data"
    if ext in BINARIES or re.search(r"\.so(?:\.\d+)+$", name.name, re.I):
        return "binary"
    if ext in ARCHIVES:
        return "archive"
    if ext in CODE:
        return "code"
    if ARCHITECTURE.search(path):
        return "architecture"
    return ""


def font_metadata(data):
    if not TTFont:
        return [], "当前环境缺少 fontTools，未解析字体内嵌元数据。"
    try:
        if data[:4] == b"wOF2" and struct.unpack_from(">I", data, 16)[0] > 64 * 1024 * 1024:
            return [], "字体解压声明超过分析限制。"
        if data[:4] == b"wOFF" and struct.unpack_from(">I", data, 16)[0] > 64 * 1024 * 1024:
            return [], "字体解压声明超过分析限制。"
        if data[:4] == b"ttcf":
            count = struct.unpack_from(">I", data, 8)[0]
            if not 1 <= count <= 32:
                return [], "字体集合的子字体数量超过分析限制。"
            fonts = TTCollection(io.BytesIO(data), lazy=True)
            try:
                return [one_font(font) for font in fonts.fonts], ""
            finally:
                fonts.close()
        with TTFont(io.BytesIO(data), lazy=True) as font:
            return [one_font(font)], ""
    except Exception:
        return [], "当前字体格式、元数据或压缩方式未能解析。"


def one_font(font):
    flags = font["OS/2"].fsType if "OS/2" in font else None
    names = font["name"] if "name" in font else None
    return {
        "family": names.getDebugName(16) or names.getDebugName(1) or "" if names else "",
        "license": names.getDebugName(13) or "" if names else "",
        "license_url": names.getDebugName(14) or "" if names else "",
        "embedding_flags": flags,
    }


def text_sketch(text):
    if len(text) > MAX_TEXT_FINGERPRINT:
        return set()
    tokens = TOKEN.findall(text)
    if len(tokens) < 60:
        return set()
    hashes = {hashlib.blake2b(" ".join(tokens[index:index + 6]).encode("utf-8"), digest_size=8).hexdigest()
              for index in range(len(tokens) - 5)}
    return set(sorted(hashes)[:512])


def image_hash(data):
    if not Image:
        return ""
    try:
        with Image.open(io.BytesIO(data), formats=["PNG", "JPEG", "WEBP", "GIF", "BMP", "TIFF"]) as image:
            if image.width * image.height > MAX_IMAGE_PIXELS:
                return ""
            pixels = list(ImageOps.exif_transpose(image).convert("L").resize((9, 8), Image.Resampling.LANCZOS).getdata())
            if max(pixels) - min(pixels) < 24:
                return ""  # Uniform artwork otherwise collides with many unrelated images.
            bits = 0
            for row in range(8):
                offset = row * 9
                for col in range(8):
                    bits = (bits << 1) | (pixels[offset + col] > pixels[offset + col + 1])
            return format(bits, "016x")
    except (OSError, ValueError, Image.DecompressionBombError):
        return ""
