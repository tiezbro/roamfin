"""Reject site-specific inputs and common credential formats before public builds."""
from pathlib import Path
import plistlib
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
VERSION = (ROOT / "VERSION").read_text().strip()


def require(test, message):
    if not test:
        raise SystemExit(message)


def inspect(path):
    data = path.read_bytes()
    for pattern in (rb"-----BEGIN [A-Z ]*PRIVATE KEY-----", rb"(?:gh[pousr]_|github_pat_|tskey-[a-z]+-)[A-Za-z0-9_-]{20,}",
                    rb"https?://[^\s/]{2,90}:[^\s/]{4,70}@", rb"(?i)[\w.+-]+@(?:gmail|icloud|outlook)\.com\b"):
        require(not re.search(pattern, data), f"Potential secret in {path.name}")
    for home in re.findall(rb"/Users/([a-zA-Z0-9_.-]+)",data):
        require(home.startswith(b"roamfin-example") or home in (b"other", b"studio"),
                f"Unexpected local user path in {path.name}")


def check_source():
    require(re.fullmatch(r"\d+\.\d+\.\d+",VERSION), "Invalid VERSION")
    require(not (ROOT/"data/cn4.txt").read_bytes(), "Refusing private seed")
    require("nExampleGateway" in (ROOT/"desktop/Sources/NetworkModel.swift").read_text(), "Private profile detected")
    require(plistlib.loads((ROOT/"desktop/Resources/Info.plist").read_bytes())["CFBundleShortVersionString"]==VERSION,
            "Metadata version mismatch")
    require(("## v"+VERSION+" ") in (ROOT/"CHANGELOG.md").read_text(), "Missing changelog")
    tracked=subprocess.check_output(["git","ls-files","-z"],cwd=ROOT).decode().split("\0")
    require("LICENSE" in tracked and "VERSION" in tracked, "Run in an indexed public checkout")
    for rel in filter(None,tracked):
        path=ROOT/rel
        require(path.is_file() and not path.is_symlink(), f"Invalid tracked path {rel}")
        require(path.suffix not in (".key",".pem",".env",".pkg",".dmg",".db",".log",".tgz",".zip",".p12")
                and path.name not in ("site.json",".DS_Store","id_rsa","id_ed25519"), f"Private artifact {rel}")
        inspect(path)
        if rel.startswith("assets/readme/") and path.name!="icon.png":
            data=path.read_bytes()
            require(data.startswith(b"\x89PNG\r\n\x1a\n"), "Only sanitized PNG screenshots are supported")
            i=8
            while i<len(data):
                n=int.from_bytes(data[i:i+4],"big")
                require(data[i+4:i+8] in (b"IHDR",b"IDAT",b"sRGB",b"IEND"),f"Metadata in {rel}")
                i+=n+12
            require(i==len(data),"Malformed screenshot")
        if path.suffix==".md":
            for href in re.findall(r"\]\(([^)]+)\)",path.read_text()):
                if "://" not in href and not href.startswith("#"):
                    require((path.parent/href.split("#")[0]).exists(),f"Broken link in {rel}: {href}")
    print("PASS public source, version, Markdown links and screenshot metadata")


def check_app(app):
    resources=app/"Contents/Resources"
    require(not (resources/"cn4-seed.txt").read_bytes(), "Embedded private seed")
    require((app/"Contents/Info.plist").read_bytes()==(ROOT/"desktop/Resources/Info.plist").read_bytes(),"Unexpected Info.plist")
    require((resources/"agent.plist").read_bytes()==(ROOT/"mac/agent.plist").read_bytes(),"Unexpected launch agent")
    for f in app.rglob("*"):
        require(not f.is_symlink(), "Unexpected app symlink")
        if f.is_file():
            inspect(f)
    with tempfile.TemporaryDirectory() as tmp:
        for pkg in resources.glob("*.pkg"):
            target=Path(tmp)/pkg.stem
            subprocess.run(["pkgutil","--expand-full",str(pkg),str(target)],check=True)
            for f in target.rglob("*"):
                if f.is_file():
                    inspect(f)
    print("PASS public application and embedded components")


if __name__=="__main__":
    check_source()
    if len(sys.argv)>1:
        check_app(Path(sys.argv[1]))
