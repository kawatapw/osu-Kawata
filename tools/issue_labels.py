#!/usr/bin/env python3
"""Pick area labels for an issue opened from one of the forms in .github/ISSUE_TEMPLATE.

Reads the issue body on stdin and prints one label per line. Only the form's own answers are
read (the line after "### Area" and "### Platform"), so text elsewhere in the body changes nothing.
"""
import re
import sys

AREAS = {
    "Crash or freeze": "area: stability",
    "Updating or installing": "area: updater",
    "Gameplay, mods or scoring": "area: gameplay",
    "Cheats (Relax, aim assist, Timewarp, changers, removers)": "area: cheats",
    "Online, multiplayer, chat or spectating": "area: online",
    "Menus, song select or options": "area: interface",
    "Skinning": "area: skinning",
    "Editor": "area: editor",
    "Audio": "area: audio",
    "Graphics or the game window": "area: graphics",
    "Input (keyboard, mouse, tablet)": "area: input",
    "Replays": "area: replays",
    "Linux, Wine or Proton": "area: linux",
}
WINE_PLATFORMS = {"Linux (Proton)", "Linux (Wine)", "macOS (Wine, CrossOver or similar)"}


def answer(body, heading):
    m = re.search(r"^### " + re.escape(heading) + r"[ \t]*\r?\n\s*\n?(.*)$", body, re.M)
    return m.group(1).strip() if m else None


def labels(body):
    out = []
    area = answer(body, "Area")
    if area in AREAS:
        out.append(AREAS[area])
    if answer(body, "Platform") in WINE_PLATFORMS and "area: linux" not in out:
        out.append("area: linux")
    return out


if __name__ == "__main__":
    print("\n".join(labels(sys.stdin.read())))
