#!/usr/bin/env python3
"""Update one dependency to its newest version. Run in the repo root.

  update-zig-dep.py --list   print all names as JSON
  update-zig-dep.py zig      newest stable Zig, in .zig-version
  update-zig-dep.py <name>   newest commit of a build.zig.zon dependency

Only downloads and rewrites files; never builds or runs the new code. For
BoringSSL it also regenerates the source lists in build.zig. When run by GitHub
Actions it writes the step outputs `changed`, `new` and `changes`.
"""
import json
import os
import re
import subprocess
import sys
import urllib.request


def replace_list(text, name, files):
    """Replace the entries of `const <name>: []const []const u8 = &.{ ... };`."""
    body = "".join(f'    "{f}",\n' for f in files)
    pattern = rf"(const {name}: \[\]const \[\]const u8 = &\.\{{\n).*?(^\}};)"
    text, count = re.subn(
        pattern, lambda m: m[1] + body + m[2], text, flags=re.S | re.M
    )
    if count != 1:
        sys.exit(f"build.zig: expected one list {name}, found {count}")
    return text


def update_boringssl_sources(repo, commit):
    url = f"https://raw.githubusercontent.com/{repo}/{commit}/gen/sources.json"
    with urllib.request.urlopen(url, timeout=60) as response:
        gen = json.load(response)
    crypto = gen["crypto"]["srcs"] + gen["bcm"]["srcs"]
    ssl = gen["ssl"]["srcs"]
    for path in crypto + ssl:
        if not re.fullmatch(r"[A-Za-z0-9_./-]+", path):
            sys.exit(f"unexpected source path: {path!r}")
    with open("build.zig") as f:
        text = f.read()
    text = replace_list(text, "crypto_sources", crypto)
    text = replace_list(text, "ssl_sources", ssl)
    with open("build.zig", "w") as f:
        f.write(text)


def update_zig():
    """Point .zig-version (used by CI and releases) at the newest stable Zig."""
    with open(".zig-version") as f:
        old = f.read().strip()
    with urllib.request.urlopen("https://ziglang.org/download/index.json", timeout=60) as response:
        index = json.load(response)

    def key(version):
        return tuple(int(part) for part in version.split("."))

    new = max((v for v in index if re.fullmatch(r"\d+\.\d+\.\d+", v)), key=key)
    if key(new) <= key(old):
        return old, old, ""
    with open(".zig-version", "w") as f:
        f.write(new + "\n")
    return old, new, index[new].get("notes", "https://ziglang.org/download/")


def update_package(name):
    with open("build.zig.zon") as f:
        zon = f.read()
    match = re.search(
        rf'\.{re.escape(name)} = \.\{{\s*\.url = "git\+(https://github\.com/([^"#]+?)\.git)#([0-9a-f]{{40}})"',
        zon,
    )
    if not match:
        sys.exit(f"build.zig.zon: no GitHub dependency named {name}")
    url, repo, old = match.groups()

    head = subprocess.run(
        ["git", "ls-remote", url, "HEAD"], check=True, capture_output=True, text=True
    ).stdout
    new = head.split()[0] if head else ""
    if not re.fullmatch(r"[0-9a-f]{40}", new):
        sys.exit(f"no HEAD commit found for {url}")
    if new == old:
        return old[:12], old[:12], ""

    subprocess.run(["zig", "fetch", f"--save={name}", f"git+{url}#{new}"], check=True)
    if name == "boringssl":
        update_boringssl_sources(repo, new)
    return old[:12], new[:12], f"https://github.com/{repo}/compare/{old}...{new}"


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    name = sys.argv[1]
    if name == "--list":
        with open("build.zig.zon") as f:
            packages = re.findall(r"\.(\w+) = \.\{\s*\.url\b", f.read())
        print(json.dumps(["zig", *packages]))
        return

    old, new, changes = update_zig() if name == "zig" else update_package(name)
    print(f"{name}: {old} -> {new}" if new != old else f"{name} is up to date ({old})")
    if output := os.environ.get("GITHUB_OUTPUT"):
        with open(output, "a") as f:
            f.write(f"changed={str(new != old).lower()}\nnew={new}\nchanges={changes}\n")


main()
