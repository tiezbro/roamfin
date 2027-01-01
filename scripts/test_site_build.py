"""Offline site export tests. No installer, SSH, or network access."""
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest

import site_build as site


class SiteBuild(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.config = json.loads((site.ROOT / "examples/site.example.json").read_text())
        cls.feed = "".join(f"{a}.{b}.0.0/16\n" for a in range(40, 53) for b in range(256))

    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.cfg = self.folder / "settings.json"
        self.cidrs = self.folder / "cn4.txt"
        self.out = self.folder / "build"
        self.cfg.write_text(json.dumps(self.config))
        self.cidrs.write_text(self.feed)

    def test_private_output(self):
        site.prepare(self.cfg, self.cidrs, self.out)
        self.assertEqual(self.out.stat().st_mode & 0o777, 0o700)
        files = {str(p.relative_to(self.out)) for p in self.out.rglob("*") if p.is_file()}
        self.assertEqual(files, set(site.FILES) | {"data/cn4.txt"})
        self.assertFalse(any(".git" in p or ".ssh" in p or p.endswith(".key") for p in files))
        self.assertEqual((self.out / "data/cn4.txt").read_text(), self.feed)
        self.assertIn("[2, 0, 0, 0, 119, 1]", (self.out / "desktop/Sources/ServiceController.swift").read_text())
        self.assertIn("gui/601/", (self.out / "desktop/Packaging/scripts/common.sh").read_text())
        self.assertIn("/Users/studio/.ssh/roamfin_key", (self.out / "mac/main.go").read_text())
        self.assertIn("100.72.0.20", (self.out / "desktop/Agent/settings.go").read_text())
        self.assertIn("100.72.0.30", (self.out / "desktop/Sources/NetworkModel.swift").read_text())
        for rel in site.FILES:
            if rel.endswith((".go", ".swift", ".plist", ".sh")):
                source = (self.out / rel).read_text()
                for placeholder in site.bindings(self.config):
                    self.assertNotIn(placeholder, source, rel)
        self.assertTrue((self.out / "desktop/build.sh").stat().st_mode & 0o100)
        with self.assertRaises(FileExistsError):
            site.prepare(self.cfg, self.cidrs, self.out)

    def test_site_go_build_inputs(self):
        site.prepare(self.cfg, self.cidrs, self.out)
        # Compile only the exported sources. Never run a site binary.
        env = dict(os.environ, GOOS="darwin", GOARCH="arm64", CGO_ENABLED="0", GOPROXY="off", GOWORK="off")
        subprocess.run(["go", "build", "./mac", "./desktop/Agent", "./cmd/roamfinctl"],
                       cwd=self.out, env=env, check=True)

    def test_invalid_config(self):
        for key, value in [
            ("user", "a;touch me"), ("user", "root"), ("user", "../who"),
            ("uid", 0), ("uid", True), ("uid", "123"), ("uid", 60501),
            ("officeGateway", "10.77.1.2"), ("officeMAC", "01:00:00:00:00:01"),
            ("officeCIDR", "10.77.0.1/24"), ("officeCIDR", "0.0.0.0/0"),
            ("macIP", "100.72.0.30"), ("exitIP", "100.100.100.100"),
            ("exitID", "nExampleGateway"), ("exitID", "node\ncommand"),
            ("extra", "untrusted"),
        ]:
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                site.bindings(dict(self.config, **{key: value}))
        self.cfg.write_text('{"uid":601,' + json.dumps(self.config)[1:])
        with self.assertRaises(ValueError):
            site.prepare(self.cfg, self.cidrs, self.out)
        self.assertFalse(self.out.exists())

    def test_bad_routes(self):
        for value in ["", "10.0.0.0/8", "192.0.2.0/24", "40.0.0.0/15", "1.0.0.1/16", "::1/128", "not-a-prefix"]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                site.seed(self.feed + value if value else "")

    def test_paths(self):
        with self.assertRaises(ValueError):
            site.prepare(self.cfg, self.cidrs, site.ROOT / "forbidden")
        with self.assertRaises(ValueError):
            site.prepare(site.ROOT / "examples/site.example.json", self.cidrs, self.out)
        alias = self.folder / "alias"
        alias.symlink_to(self.cfg)
        with self.assertRaises(ValueError):
            site.prepare(alias, self.cidrs, self.out)
        other = self.folder / "checkout"
        (other / ".git").mkdir(parents=True)
        with self.assertRaises(ValueError):
            site.prepare(self.cfg, self.cidrs, other / "build")
        self.out.symlink_to(self.folder / "absent")
        with self.assertRaises(FileExistsError):
            site.prepare(self.cfg, self.cidrs, self.out)
        self.assertFalse((self.folder / "absent").exists())
        self.assertFalse((site.ROOT / "forbidden").exists())


if __name__ == "__main__":
    unittest.main()
