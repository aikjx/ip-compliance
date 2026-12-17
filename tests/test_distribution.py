import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from zipfile import ZipFile

from ipguard import VERSION
from scripts.package_channels import package


class DistributionTests(unittest.TestCase):
    def test_codebuddy_plugin_has_root_manifest_and_runs_packaged_mcp(self):
        with tempfile.TemporaryDirectory() as temp:
            area = Path(temp)
            package(area)
            installed = area / "CodeBuddy plug-in"
            with ZipFile(area / f"ip-compliance-codebuddy-plugin-{VERSION}.zip") as archive:
                manifest = json.loads(archive.read(".codebuddy-plugin/plugin.json"))
                self.assertEqual(manifest["name"], "ip-compliance")
                self.assertEqual(manifest["version"], VERSION)
                self.assertIn("skills/audit-project-ip/SKILL.md", archive.namelist())
                self.assertIn("requirements-optional.txt", archive.namelist())
                readme = archive.read("README.md").decode("utf-8")
                self.assertIn("## English", readme)
                self.assertIn("## 简体中文", readme)
                self.assertIsNone(archive.testzip())
                archive.extractall(installed)

            project = area / "authorized project"
            project.mkdir()
            (project / "requirements.txt").write_text("requests==2.32.5\n", encoding="utf-8")
            mcp = json.loads((installed / "mcp.json").read_text(encoding="utf-8"))
            server = mcp["mcpServers"]["ip-compliance"]
            self.assertEqual((server["type"], server["command"]), ("stdio", "python"))
            args = [part.replace("${PLUGIN_ROOT}", str(installed)) for part in server["args"]]
            cwd = server["cwd"].replace("${PLUGIN_ROOT}", str(installed))
            env = {key: value for key, value in os.environ.items() if not key.startswith("IPGUARD_MCP_")}
            env["IPGUARD_MCP_ROOT"] = str(project)
            messages = [
                {"id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                                                              "clientInfo": {"name": "package-test", "version": "1"}}},
                {"method": "notifications/initialized"},
                {"id": 2, "method": "tools/call", "params": {"name": "scan_project", "arguments": {"project": "."}}},
            ]
            requests = "".join(json.dumps({"jsonrpc": "2.0", **message}) + "\n" for message in messages)
            process = subprocess.run([sys.executable, *args], cwd=cwd, env=env, input=requests,
                                     capture_output=True, encoding="utf-8", timeout=20)
            self.assertEqual(process.returncode, 0, process.stderr)
            replies = [json.loads(line) for line in process.stdout.splitlines()]
            self.assertEqual(replies[0]["result"]["serverInfo"]["version"], VERSION)
            scan = replies[1]["result"]
            self.assertFalse(scan["isError"], scan)
            self.assertEqual(scan["structuredContent"]["project"], project.name)
            self.assertEqual(scan["structuredContent"]["component_records"], 1)
            self.assertEqual(scan["structuredContent"]["standards"]["license_catalog"]["license_ids"], 721)

    def test_workbuddy_skill_zip_still_has_standalone_entrypoint(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp)
            package(output)
            installed = output / "WorkBuddy skill"
            with ZipFile(output / f"ip-compliance-workbuddy-{VERSION}.zip") as archive:
                self.assertIn("SKILL.md", archive.namelist())
                self.assertIn("engine/run.py", archive.namelist())
                self.assertIn("LICENSE.md", archive.namelist())
                self.assertNotIn("LICENSE", archive.namelist())
                self.assertTrue(all(len(Path(name).parts) <= 2 for name in archive.namelist()))
                archive.extractall(installed)
            sample = Path(__file__).resolve().parents[1] / "examples/release-sample"
            report_dir = output / "skill-reports"
            result = subprocess.run([
                sys.executable, "engine/run.py", "scan", str(sample), "--out", str(report_dir),
            ], cwd=installed, env={**os.environ, "PYTHONUTF8": "1"},
                capture_output=True, encoding="utf-8", timeout=30)
            self.assertEqual(result.returncode, 1, (result.stdout, result.stderr))
            report = json.loads(next(report_dir.rglob("report.json")).read_text(encoding="utf-8"))
            self.assertEqual(report["scanner_version"], VERSION)

    def test_workbuddy_market_skill_has_listing_metadata_and_runs_offline(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp)
            package(output)
            installed = output / "WorkBuddy market"
            with ZipFile(output / f"ip-compliance-workbuddy-market-{VERSION}.zip") as archive:
                self.assertIsNone(archive.testzip())
                self.assertEqual({path.split("/")[0] for path in archive.namelist()}, {"audit-project-ip"})
                self.assertTrue(all(len(Path(name).parts) <= 3 for name in archive.namelist()))
                skill = archive.read("audit-project-ip/SKILL.md").decode("utf-8")
                _, header, instructions = skill.split("---", 2)
                fields = dict(line.split(": ", 1) for line in header.strip().splitlines())
                for key in ("name", "description", "display_name", "display_name_en",
                            "description_zh", "description_en", "version", "author"):
                    self.assertTrue(fields[key])
                self.assertEqual(fields["name"], "audit-project-ip")
                self.assertEqual(json.loads(fields["version"]), VERSION)
                self.assertIn("python scripts/run.py scan", instructions)
                archive.extractall(installed)

            sample = Path(__file__).resolve().parents[1] / "examples/release-sample"
            report_dir = output / "market-reports"
            result = subprocess.run([
                sys.executable, "scripts/run.py", "scan", str(sample), "--out", str(report_dir),
            ], cwd=installed / "audit-project-ip", env={**os.environ, "PYTHONUTF8": "1"},
                capture_output=True, encoding="utf-8", timeout=30)
            self.assertEqual(result.returncode, 1, (result.stdout, result.stderr))
            report = json.loads(next(report_dir.rglob("report.json")).read_text(encoding="utf-8"))
            self.assertTrue(report["gate"]["blocked"])
            self.assertEqual(report["scanner_version"], VERSION)

    def test_workbuddy_expert_zip_resolves_marketplace_resources_from_root(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp)
            package(output)
            with ZipFile(output / f"ip-compliance-workbuddy-expert-{VERSION}.zip") as archive:
                self.assertIsNone(archive.testzip())
                manifest = json.loads(archive.read(".codebuddy-plugin/plugin.json"))
                self.assertEqual(manifest["expertType"], "agent")
                self.assertEqual(manifest["version"], VERSION)
                self.assertEqual(manifest["plugin"], manifest["name"])
                self.assertIn("@", manifest["author"]["email"])
                self.assertEqual(manifest["categoryId"], "11-SecurityCompliance")
                self.assertIn(len(manifest["displayDescription"]["zh"]), range(40, 51))
                self.assertEqual(len(manifest["tags"]), 3)
                self.assertEqual(len(manifest["quickPrompts"]), 3)
                self.assertEqual(manifest["defaultInitPrompt"], manifest["quickPrompts"][0])
                agent_paths = [Path(path).as_posix() for path in manifest["agents"]]
                self.assertIn(f"agents/{manifest['agentName']}.md", agent_paths)
                for path in agent_paths:
                    agent = archive.read(path).decode("utf-8")
                    _, frontmatter, _ = agent.split("---", 2)
                    fields = dict(line.split(": ", 1) for line in frontmatter.strip().splitlines())
                    self.assertEqual(fields["name"], Path(path).stem)
                    self.assertEqual(json.loads(fields["displayName"]), manifest["displayName"])
                    self.assertEqual(json.loads(fields["profession"]), manifest["profession"])
                    self.assertNotIn("tools", fields)
                    self.assertEqual(json.loads(fields["skills"]), [Path(s).name for s in manifest["skills"]])
                for skill in manifest["skills"]:
                    base = Path(skill).as_posix()
                    self.assertIn(f"{base}/SKILL.md", archive.namelist())
                    self.assertIn(f"{base}/scripts/run.py", archive.namelist())
                    for name in archive.namelist():
                        if name.startswith(base + "/"):
                            relative = name[len(base) + 1:]
                            self.assertLessEqual(len(Path(relative).parts), 2, name)
                avatar = archive.read(manifest["avatar"])
                self.assertTrue(avatar.startswith(b"\x89PNG\r\n\x1a\n"))
                self.assertEqual(struct.unpack(">II", avatar[16:24]), (512, 512))
                self.assertLessEqual(len(avatar), 500_000)

    def test_skill_packages_have_required_frontmatter(self):
        required = ("slug", "version", "displayName", "summary", "display_name", "display_name_en",
                    "description_zh", "description_en")

        def frontmatter(text):
            _, block, _ = text.split("---", 2)
            fields = {}
            for line in block.strip().splitlines():
                if ": " in line:
                    key, value = line.split(": ", 1)
                    fields[key] = json.loads(value) if value.startswith('"') else value
            return fields

        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp)
            package(output)
            sources = [
                (output / f"ip-compliance-workbuddy-{VERSION}.zip", "SKILL.md"),
                (output / f"ip-compliance-workbuddy-market-{VERSION}.zip", "audit-project-ip/SKILL.md"),
                (output / f"ip-compliance-workbuddy-expert-{VERSION}.zip", "skills/audit-project-ip/SKILL.md"),
            ]
            for archive_path, member in sources:
                with ZipFile(archive_path) as archive:
                    fields = frontmatter(archive.read(member).decode("utf-8"))
                    for key in required:
                        self.assertTrue(fields.get(key), (archive_path.name, key))
                    self.assertEqual(fields["version"], VERSION)
            folder = output / f"aikjx-ip-compliance-{VERSION}"
            fields = frontmatter((folder / "SKILL.md").read_text(encoding="utf-8"))
            for key in required:
                self.assertTrue(fields.get(key), ("skillhub folder", key))
            self.assertEqual(fields["version"], VERSION)

    def test_local_zip_runs_sample_without_host_application(self):
        with tempfile.TemporaryDirectory() as temp:
            area = Path(temp)
            package(area)
            installed = area / "offline distribution"
            with ZipFile(area / f"ip-compliance-local-{VERSION}.zip") as archive:
                self.assertTrue({"README.md", "README.zh-CN.md", "start.bat", "start.sh"} <= set(archive.namelist()))
                archive.extractall(installed)
            out = area / "reports"
            process = subprocess.run([
                sys.executable, "-m", "ipguard", "scan", "examples/release-sample", "--out", str(out),
            ], cwd=installed, capture_output=True, encoding="utf-8", env={**os.environ, "PYTHONUTF8": "1"}, timeout=30)
            self.assertEqual(process.returncode, 1, (process.stdout, process.stderr))
            report_path = next(out.rglob("report.json"))
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertTrue(report["gate"]["blocked"])
            self.assertEqual(report["scanner_version"], VERSION)
