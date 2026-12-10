# IPGuard · Project IP Compliance

[简体中文](README.zh-CN.md)

Scan a repository or release directory locally for licensing and IP risk signals. IPGuard connects each finding to evidence, a suggested fix, and a reviewer. Run it before shipping dependencies, fonts, artwork, SDKs, models, or datasets. The CLI works offline with Python 3.8 or later and requires no account.

## Run a scan

~~~sh
python -m ipguard scan examples/release-sample
python -m ipguard serve --open
~~~

Use `python3` on systems that provide that command. The sample intentionally triggers findings. Open `report.html` in the run directory printed by the CLI. Each scan also writes `report.json` and `findings.csv`. Exit code `0` clears the configured gate, `1` reports findings at or above the gate, and `2` indicates an input or execution failure.

## Check a build before release

~~~sh
python -m ipguard scan ./release --scenario distribution --markets CN,EU,US --standards-profile enterprise --sbom ./release.cdx.json
~~~

The enterprise profile requires a qualifying, explicitly imported build SBOM. It checks key fields, component versions, and license declarations for supported CycloneDX and SPDX JSON. The report records SHA-256 digests and coverage gaps. The local SPDX catalog recognizes 721 license identifiers and 72 exception identifiers from pinned upstream snapshots. Project policy and evidence determine what gets escalated. See the [coverage matrix](docs/COVERAGE.md).

Run Syft on the delivered artifact to generate a build SBOM. Import a ScanCode report for deeper file-level license detection. A local reference library can add matches for approved code and image samples. Trademark, patent, and rights ownership findings require human review.

For font family discovery, document embedding, and commercial terms review, see the [font and commercial compliance guide](docs/FONT-BUSINESS.md).

For font metadata, perceptual image matching, or TOML support on Python versions before 3.11, install the optional packages with `python -m pip install -r requirements-optional.txt`.

## Plugins and integrations

Run `python scripts/package_channels.py` from a repository checkout to build the distributions. The local ZIP includes the CLI, workbench, startup scripts, and a sample. Choose the CodeBuddy plugin ZIP for plugin import, the standalone WorkBuddy ZIP for skill upload, or the Codex ZIP for Codex. [Bilingual installation guide](docs/PLUGIN.md)

The MCP server restricts scans to an operator-configured root. The CLI and local workbench scan without a model. Optional model review is configured separately. [Model integration](docs/MODEL-INTEGRATION.md) · [Enterprise rollout](docs/ADOPTION.md)

<<<<<<< HEAD
Run `python scripts/package_public.py` for the free ChatGPT report-review submission bundle and the standalone report site. [ChatGPT submission and report-site deployment](docs/CHATGPT-AND-SHOP.md)

## Contribute

Run `python -m unittest discover -s tests -v`. Useful contributions include reproducible detection fixtures, ecosystem adapters, and documentation in either language. [Contribution guide](CONTRIBUTING.md) · [Adoption roadmap](docs/GROWTH.md)

=======
## Contribute

Run `python -m unittest discover -s tests -v`. Useful contributions include reproducible detection fixtures, ecosystem adapters, and documentation in either language. [Contribution guide](CONTRIBUTING.md) · [Adoption roadmap](docs/GROWTH.md)

>>>>>>> ebf567e3c272b5dee9bae3515cd22c00df62038c
The project is licensed under [MIT](LICENSE). The bundled [identifier catalog](ipguard/spdx_catalog.py) carries its upstream notices.
