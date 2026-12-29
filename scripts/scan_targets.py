"""Find agent instruction files in a folder.

Only files that a coding agent or an assistant framework reads as instructions
are returned, by name or by place. Ordinary documentation stays out: a README
has no reason to declare an instruction hierarchy.
"""

import os
from pathlib import Path

# File names, compared in lower case.
INSTRUCTION_NAMES = frozenset({
    "skill.md", "agents.md", "agents.override.md", "agent.md", "claude.md", "claude.local.md",
    "gemini.md", "qwen.md", "copilot-instructions.md", ".cursorrules", ".windsurfrules",
    ".clinerules", ".goosehints", "system_prompt.md", "system_prompt.txt", "system-prompt.md",
    "system-prompt.txt", "systemprompt.md", "systemprompt.txt",
})
INSTRUCTION_SUFFIXES = (
    ".mdc", ".agent.md", ".prompt.md", ".instructions.md", ".chatmode.md", ".prompt.txt", ".prompt",
)
# Every .md or .txt file below these folders. A pair means "second inside first".
INSTRUCTION_FOLDERS = frozenset({"prompts", "system_prompts", "system-prompts", ".clinerules"})
INSTRUCTION_FOLDER_PAIRS = frozenset({
    (".claude", "agents"), (".claude", "commands"), (".claude", "rules"),
    (".github", "agents"), (".github", "prompts"), (".github", "instructions"), (".github", "chatmodes"),
    (".cursor", "rules"), (".cursor", "commands"), (".windsurf", "rules"), (".roo", "rules"),
})
SKIPPED_FOLDERS = frozenset({
    ".git", ".hg", ".svn", "node_modules", "bower_components", "site-packages", "__pycache__",
    ".venv", "venv", ".tox", ".nox",
})
MAX_FILE_BYTES = 1_000_000


def _is_instruction_file(relative, above):
    """``above`` holds the names of the folder that is scanned and its parent."""
    name = relative.name.lower()
    if name in INSTRUCTION_NAMES or name.endswith(INSTRUCTION_SUFFIXES):
        return True
    folders = [part.lower() for part in (*above, *relative.parts[:-1])]
    return name.endswith((".md", ".txt")) and (
        bool(INSTRUCTION_FOLDERS.intersection(folders))
        or bool(INSTRUCTION_FOLDER_PAIRS.intersection(zip(folders, folders[1:]))))


def find_instruction_files(root):
    """Return (paths, skipped) for a folder, both in a stable order.

    ``skipped`` holds (path, reason) for instruction files that were found but
    not returned. A symbolic link is followed only when it stays inside the
    folder: in a pull request, "AGENTS.md" can point at any file on the machine.
    """
    root = Path(root)
    real_root = root.resolve()
    above = (real_root.parent.name, real_root.name)
    found, skipped = [], []
    for folder, subfolders, names in os.walk(root):
        subfolders[:] = sorted(name for name in subfolders if name.lower() not in SKIPPED_FOLDERS)
        for name in sorted(names):
            path = Path(folder) / name
            if not _is_instruction_file(path.relative_to(root), above):
                continue
            shown = str(path)
            try:
                real = path.resolve(strict=True)
                if path.is_symlink() and real_root not in real.parents:
                    skipped.append((shown, "symbolic link to a file outside the folder"))
                elif not real.is_file():
                    skipped.append((shown, "not a regular file"))
                elif real.stat().st_size > MAX_FILE_BYTES:
                    skipped.append((shown, f"larger than {MAX_FILE_BYTES} bytes; name it directly to scan it"))
                else:
                    found.append(shown)
            except (OSError, RuntimeError):  # broken link or link loop
                skipped.append((shown, "cannot be opened"))
    return found, skipped
