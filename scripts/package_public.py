"""Build ChatGPT report-review and independent report-shop bundles."""

import argparse
from pathlib import Path

from package_channels import ROOT, zip_write


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=ROOT / "dist")
    output = parser.parse_args().out.resolve()
    output.mkdir(parents=True, exist_ok=True)

    chatgpt = ROOT / "channels/chatgpt"
    skill = "skills/review-ipguard-report/SKILL.md"
    icon = "assets/ipguard.png"
    license_bytes = (ROOT / "LICENSE").read_bytes()
    plugin = output / "ipguard-chatgpt-free-1.0.0.zip"
    zip_write(plugin, {"plugin.json": (chatgpt / "plugin.json").read_bytes(),
                       skill: (chatgpt / skill).read_bytes(),
                       icon: (chatgpt / icon).read_bytes(), "LICENSE.md": license_bytes})
    print(plugin)

    shop = output / "ipguard-report-shop-1.0.0.zip"
    files = ("report_shop.py", "shop_web/index.html", "shop_web/shop.js", "shop_web/shop.css",
             "docs/CHATGPT-AND-SHOP.md")
    shop_files = {path: (ROOT / path).read_bytes() for path in files}
    shop_files["LICENSE.md"] = license_bytes
    zip_write(shop, shop_files)
    print(shop)


if __name__ == "__main__":
    main()
