"""Render only canonical documentation; never copy repository files wholesale."""
import argparse
import html
import posixpath
import shutil
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit, quote
import mistune

ROOT = Path(__file__).resolve().parents[1]
REPO = "https://github.com/gamba69/KeePassXC-Kdbx"
PAGES = [
    ("README.md", "index.html", "Overview"),
    ("API.md", "api.html", "Public API"),
    ("ARCHITECTURE.md", "architecture.html", "Architecture"),
    ("COMPLIANCE.md", "compliance.html", "Format compliance"),
    ("SECURITY.md", "security.html", "Security"),
    ("PERFORMANCE.md", "performance.html", "Performance"),
    ("TESTING.md", "testing.html", "Testing"),
    ("tools/KeePassXC.Kdbx.CompatibilityTester/README.md", "tester.html", "Compatibility Tester"),
    ("CHANGELOG.md", "changelog.html", "Changelog"),
    ("UPSTREAM.md", "upstream.html", "Upstream"),
    ("THIRD-PARTY-NOTICES.md", "notices.html", "Third-party notices"),
    ("LICENSE", "license.html", "License"),
]
TARGETS = {src: dest for src, dest, _ in PAGES}


class Renderer(mistune.HTMLRenderer):
    def __init__(self, source):
        super().__init__(escape=True)
        self.source = source
        self.ids = set()

    def heading(self, text, level, **attrs):
        import re
        plain = html.unescape(re.sub(r"<[^>]+>", "", text)).lower()
        slug = re.sub(r"[^\w\- ]", "", plain).replace(" ", "-") or "section"
        base = slug
        index = 1
        while slug in self.ids:
            slug = f"{base}-{index}"
            index += 1
        self.ids.add(slug)
        return f'<h{level} id="{html.escape(slug, quote=True)}">{text}</h{level}>\n'

    def link(self, text, url, title=None):
        parts = urlsplit(url)
        if not parts.scheme and not parts.netloc and parts.path:
            path = posixpath.normpath(posixpath.join(posixpath.dirname(self.source), parts.path))
            if path in TARGETS:
                url = urlunsplit(("", "", TARGETS[path], parts.query, parts.fragment))
            elif not path.startswith("../") and not path.startswith("/"):
                url = f"{REPO}/blob/main/{quote(path, safe='/')}" + (f"#{parts.fragment}" if parts.fragment else "")
        return super().link(text, url, title)


def build(output):
    output = output.resolve()
    if output.exists() and any(output.iterdir()):
        raise ValueError("Output directory must be empty; refusing to overwrite files")
    output.mkdir(parents=True, exist_ok=True)
    version = ET.parse(ROOT / "Directory.Build.props").findtext("./PropertyGroup/Version")
    if not version:
        raise ValueError("Missing source version")
    for source, target, label in PAGES:
        data = (ROOT / source).read_text(encoding="utf-8-sig")
        if not data.strip():
            raise ValueError(f"Empty documentation: {source}")
        if source == "LICENSE":
            content = "<h1>License</h1><pre>" + html.escape(data) + "</pre>"
        else:
            markdown = mistune.create_markdown(renderer=Renderer(source), plugins=["table", "strikethrough", "url"])
            content = markdown(data)
        nav = "".join(f'<a href="{dest}"' + (' aria-current="page"' if dest == target else '') + f'>{html.escape(name)}</a>' for _, dest, name in PAGES)
        title = html.escape(label)
        rendered = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} | KeePassXC Kdbx</title><link rel="stylesheet" href="site.css"></head>
<body><a class="skip" href="#main">Skip to content</a><header><a class="brand" href="index.html">KeePassXC Kdbx</a><span>Documentation · {html.escape(version)}</span><div class="links"><a href="{REPO}">GitHub</a><a href="{REPO}/releases">Releases</a><a href="https://www.nuget.org/packages/KeePassXC.Kdbx">NuGet</a></div></header>
<div class="layout"><nav aria-label="Documentation">{nav}</nav><main id="main">{content}<footer>Independent MIT-licensed project. Not affiliated with KeePassXC. <a href="{REPO}/blob/main/{quote(source, safe='/')}">View source document</a>.</footer></main></div></body></html>"""
        (output / target).write_text(rendered, encoding="utf-8")
    shutil.copyfile(ROOT / "docs/site/site.css", output / "site.css")
    (output / ".nojekyll").write_text("", encoding="utf-8")
    print(f"Generated {len(PAGES)} documentation pages for {version}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    build(parser.parse_args().output)
