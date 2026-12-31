"""The shipped tool list (llm/arsenal/tools.json) keeps the promises the engine relies on."""
import json
import re
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
LIST = HERE / "arsenal" / "tools.json"
DATA = json.loads(LIST.read_text(encoding="utf-8"))
TOOLS = DATA["tools"]
FETCH = ("pip", "npm", "gem", "go", "git", "script", "binary")
ROUTES = FETCH + ("apt", "base", "feature", "none")
NAME = re.compile(r"^[a-z0-9][a-z0-9.+_-]{0,80}$")


def test_the_list_is_large_and_every_collection_has_tools():
    assert len(TOOLS) > 1500
    for key, group in DATA["collections"].items():
        assert group["title"]
        assert sum(key in t["in"] for t in TOOLS.values()) > 50, key


def test_every_tool_has_a_valid_name_route_and_collection():
    for name, tool in TOOLS.items():
        assert NAME.fullmatch(name), name
        assert tool["route"] in ROUTES, name
        assert tool["in"] and all(k in DATA["collections"] for k in tool["in"]), name
        assert tool["desc"], name


def test_package_tools_name_their_package_and_impossible_ones_say_why():
    for name, tool in TOOLS.items():
        if tool["route"] == "apt":
            assert re.fullmatch(r"[a-z0-9][a-z0-9.+-]+", tool["apt"]), name
        if tool["route"] == "none":
            assert tool.get("why"), name
        if tool["route"] == "feature":
            assert tool.get("spectranox"), name


def test_every_recipe_is_pinned_to_what_was_tried():
    for name, tool in TOOLS.items():
        route = tool["route"]
        if route == "pip":
            assert "==" in tool["pip"], name
        elif route == "npm":
            assert re.search(r"@\d", tool["npm"]), name
        elif route == "go":
            assert re.search(r"@v?\d|@[0-9a-f]{12,}", tool["go"]), name
        elif route == "git":
            assert tool["git"].startswith("https://") and re.fullmatch(r"[0-9a-f]{40}", tool.get("git_ref", "")), name
        elif route in ("script", "binary"):
            assert tool["url"].startswith("https://"), name
            assert re.fullmatch(r"[0-9a-f]{64}", tool.get("sha256", "")), name
        if route in FETCH:
            for command, target in (tool.get("commands") or {}).items():
                assert re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+_-]*", command), name
                assert ".." not in target and not target.startswith("/"), name


def test_no_text_a_user_sees_names_the_base_system():
    for name, tool in TOOLS.items():
        for field in ("desc", "note", "differs", "why", "spectranox"):
            assert not re.search(r"\bkali\b", str(tool.get(field, "")), re.I), (name, field)
    for group in DATA["collections"].values():
        assert not re.search(r"kali|parrot|remnux|tails|qubes|backbox|fedora|arch linux|security onion", group["title"], re.I)


def test_the_build_installs_the_engine_in_every_image():
    scripts = HERE.parent / "live-build" / "scripts"
    apply = (scripts / "apply-union-tools.sh").read_text(encoding="utf-8")
    for part in ("spectranox_arsenal.py", "arsenal/tools.json", "spectranox-arsenal", "profile.d/spectranox-tools.sh",
                 "install-map.tsv"):
        assert part in apply
    assert "apply-union-tools.sh" in (scripts / "apply-control.sh").read_text(encoding="utf-8")
    assert "apply-union-tools.sh" in (scripts / "make-dev-disk.sh").read_text(encoding="utf-8")


def test_every_file_of_the_install_map_exists():
    features = HERE.parent / "live-build" / "union" / "features"
    for line in (features / "install-map.tsv").read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        source, place, rights = line.split("\t")
        assert (features / source.replace("\\", "/")).is_file(), source
        assert place.startswith("/") and ".." not in place and re.fullmatch(r"[0-7]{3}", rights.strip()), line
