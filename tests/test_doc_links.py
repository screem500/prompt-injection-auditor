"""Links between the documents lead somewhere (v2.13).

Sections moved from the README into references/, and a moved heading breaks a
link without any other sign. Only links inside the repository are checked.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LINK = re.compile(r"\]\(([^()\s]+)\)")
HEADING = re.compile(r"^#{1,6} +(.+?) *#*$")


def prose(text):
    """The lines outside fenced code, without inline code."""
    lines, fence = [], None
    for line in text.splitlines():
        mark = re.match(r" {0,3}(`{3,}|~{3,})", line)
        if mark and fence is None:
            fence = mark.group(1)
        elif mark and mark.group(1).startswith(fence):
            fence = None
        elif fence is None:
            lines.append(line)
    return lines


def anchors(text):
    """The anchors that GitHub gives to the headings of a document."""
    found, seen = set(), {}
    for line in prose(text):
        heading = HEADING.match(line)
        if not heading:
            continue
        title = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading.group(1)).replace("`", "").lower()
        slug = re.sub(r"[^\w\- ]", "", title).replace(" ", "-")
        count = seen.get(slug, 0)
        seen[slug] = count + 1
        found.add(f"{slug}-{count}" if count else slug)
    return found


def broken_links(root):
    documents = [path for path in [*root.glob("*.md"), *(root / "references").glob("*.md")]]
    texts = {path.resolve(): path.read_text(encoding="utf-8") for path in documents}
    problems = []
    for path in documents:
        for line in prose(texts[path.resolve()]):
            for target in LINK.findall(re.sub(r"`[^`]*`", "", line)):
                if re.match(r"[a-z][a-z0-9+.-]*:|//", target, re.IGNORECASE):
                    continue
                name, _, anchor = target.partition("#")
                file = (path.parent / name).resolve() if name else path.resolve()
                if not file.exists():
                    problems.append(f"{path.name}: {target} (no such file)")
                elif anchor and file in texts and anchor not in anchors(texts[file]):
                    problems.append(f"{path.name}: {target} (no such heading)")
    return problems


class DocumentLinkTests(unittest.TestCase):
    def test_every_link_inside_the_repository_resolves(self):
        self.assertEqual(broken_links(ROOT), [])

    def test_anchors_follow_github(self):
        text = "## What's inside?\n## `new_tag()` and tags\n## Twice\n## Twice\n```\n# not a heading\n```\n## بالعربية\n"
        self.assertEqual(anchors(text), {"whats-inside", "new_tag-and-tags", "twice", "twice-1", "بالعربية"})


if __name__ == "__main__":
    unittest.main()
