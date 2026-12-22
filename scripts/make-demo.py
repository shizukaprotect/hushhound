#!/usr/bin/env python3
"""Rebuilds docs/demo.gif and docs/screens/*.png from what hushhound really prints.

    go build -o hushhound . && python3 scripts/make-demo.py --hushhound ./hushhound

Run it after a release that changes the output, and copy the printed console blocks into
README.md and README.tr.md. Needs git, Pillow, Playwright with Chromium, and the DejaVu Sans
Mono and Inter fonts. The repositories are temporary and every key in them is made up at run
time, from a fixed seed, so two runs give the same text.
"""
import argparse
import html
import os
import pathlib
import random
import re
import shutil
import subprocess
import tempfile
import zlib

from PIL import Image, ImageDraw, ImageFont

ROOT = pathlib.Path(__file__).resolve().parent.parent
ALNUM = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
MONO = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
MONO_BOLD = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"
LEVELS = r"^(HIGH|MEDIUM|LOW) (\S+)(.*)$"


def rand(rng, n, alphabet=ALNUM):
    return "".join(rng.choice(alphabet) for _ in range(n))


def github_token(rng):
    """A made-up classic token with a valid checksum, so the real rule reports it."""
    body = rand(rng, 30)
    n, tail = zlib.crc32(body.encode()), ""
    while n:
        n, r = divmod(n, 62)
        tail = ALNUM[r] + tail
    return "ghp" + "_" + body + tail.rjust(6, "0")


class Repo:
    def __init__(self, base, name, author, binary):
        self.dir = base / name
        self.dir.mkdir()
        bindir = base / "bin"
        if not bindir.exists():
            bindir.mkdir()
            shutil.copy(binary, bindir / "hushhound")
        self.env = {
            "PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}", "HOME": str(base),
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": author, "GIT_COMMITTER_NAME": author,
            "GIT_AUTHOR_EMAIL": "demo@example.org", "GIT_COMMITTER_EMAIL": "demo@example.org",
        }
        self.run("git", "init", "-q", "-b", "main", ".")

    def run(self, *cmd):
        p = subprocess.run(cmd, cwd=self.dir, env=self.env, text=True,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return p.stdout.rstrip("\n")

    def write(self, name, text):
        path = self.dir / name
        path.parent.mkdir(exist_ok=True)
        path.write_text(text)

    def commit(self, message, date):
        self.env["GIT_AUTHOR_DATE"] = self.env["GIT_COMMITTER_DATE"] = date
        self.run("git", "add", "-A")
        self.run("git", "commit", "-q", "--allow-empty", "-m", message)


def expect(text, *wanted):
    for w in wanted:
        if w not in text:
            raise SystemExit(f"expected {w!r} in the output, got:\n{text}")
    return text


# --- still pictures -------------------------------------------------------------------------

CSS = """
* { box-sizing: border-box } body { margin: 0; background: #fff }
.card { margin: 20px; border: 1px solid #2a3358; border-radius: 16px; background: #0d1326;
  color: #d9def2; box-shadow: 0 18px 40px rgba(0,0,0,.45); overflow: hidden }
.bar { height: 40px; background: #141b34; border-bottom: 1px solid #242d50; display: flex;
  align-items: center; padding: 0 16px; font: 13px 'Liberation Sans', sans-serif; color: #8d96bd }
.bar i { width: 12px; height: 12px; border-radius: 50%; margin-right: 8px }
.bar span { margin-left: 12px }
pre { margin: 0; padding: 18px 22px; font: 15px/23.3px 'DejaVu Sans Mono', monospace }
.p { color: #b4a2ff } .c { color: #7680a8 } .HIGH { color: #ff6b78 } .MEDIUM { color: #ffcc66 }
.LOW { color: #7fb4ff } b { font-weight: 700 }
.md { padding: 22px 24px 20px; font: 14px/1.5 Inter, sans-serif; color: #b4bde0 }
.md h3 { margin: 0 0 8px; font-size: 20px; color: #e4e8fb } .md p { margin: 0 0 14px }
.md table { width: 100%; border-collapse: collapse; font-size: 13px; color: #d9def2 }
.md th, .md td { border: 1px solid #2a3358; padding: 7px 10px; text-align: left; white-space: nowrap }
.md th { background: #141b34 }
.md code { font: 12px 'DejaVu Sans Mono', monospace; background: #1a2244; border-radius: 5px; padding: 2px 5px }
"""


def color_lines(text):
    out = []
    for line in text.split("\n"):
        m = re.match(LEVELS, line)
        if m:
            level, where, rest = map(html.escape, m.groups())
            line = f'<b class="{level}">{level}</b> <b>{where}</b>{rest}'
        else:
            line = html.escape(line)
        out.append(line)
    return "\n".join(out)


def terminal(title, command, output, note=""):
    note = f'<span class="c">{html.escape(note)}</span>\n' if note else ""
    return (f'<div class="card"><div class="bar"><i style="background:#ff5f6b"></i>'
            f'<i style="background:#ffc95c"></i><i style="background:#58dc98"></i><span>{title}</span></div>'
            f'<pre><span class="p">$</span> {html.escape(command)}\n{note}{color_lines(output)}</pre></div>')


def summary(markdown):
    def inline(s):
        s = html.escape(s, quote=False)
        parts = re.split(r"`([^`]*)`", s)  # odd ones are code, where ** is not bold
        return "".join(f"<code>{x}</code>" if i % 2 else re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", x)
                       for i, x in enumerate(parts))

    lines = [x for x in markdown.split("\n") if x]
    rows = [[c.strip() for c in x.strip("|").split("|")] for x in lines if x.startswith("|")]
    head = "".join(f"<th>{inline(c)}</th>" for c in rows[0])
    body = "".join(
        "<tr>" + f'<td><b class="{r[0]}">{r[0]}</b></td>' + "".join(f"<td>{inline(c)}</td>" for c in r[1:]) + "</tr>"
        for r in rows[2:])
    title = next(x for x in lines if x.startswith("### "))[4:]
    para = next(x for x in lines if x.startswith("**"))
    return (f'<div class="card"><div class="bar">Actions · secrets · Summary</div><div class="md">'
            f"<h3>{inline(title)}</h3><p>{inline(para)}</p>"
            f"<table><tr>{head}</tr>{body}</table></div></div>")


def shoot(pages, out):
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        browser = p.chromium.launch()
        for name, (width, body) in pages.items():
            page = browser.new_page(viewport={"width": width, "height": 300}, device_scale_factor=2)
            page.set_content(f"<style>{CSS}</style>{body}")
            height = page.evaluate("Math.ceil(document.querySelector('.card').getBoundingClientRect().bottom) + 20")
            page.screenshot(path=out / f"{name}.png", clip={"x": 0, "y": 0, "width": width, "height": height},
                            full_page=True)
            print(f"docs/screens/{name}.png: width={width} height={height} (scripts/build-site.py names the size)")
        browser.close()


# --- the animation --------------------------------------------------------------------------

W, H, LINE, TOP, ROWS = 940, 372, 21, 38, 15


def frame(lines, cursor):
    img = Image.new("RGB", (W, H), "#0d1117")
    d = ImageDraw.Draw(img)
    font, bold = ImageFont.truetype(MONO, 15), ImageFont.truetype(MONO_BOLD, 15)
    d.rectangle((0, 0, W, 28), fill="#161b22")
    for x, c in ((14, "#ff5f57"), (34, "#febc2e"), (54, "#28c840")):
        d.ellipse((x, 9, x + 12, 21), fill=c)
    d.text((W / 2, 15), "~/shop", font=font, fill="#6e7681", anchor="mm")
    y = TOP
    lines = lines[-ROWS:]
    for i, line in enumerate(lines):
        x = 18
        m = re.match(LEVELS, line)
        if line.startswith("$"):
            parts = [("$", bold, "#3fb950"), (line[1:], font, "#c9d1d9")]
        elif m:
            parts = [(m[1], bold, "#ff7b72" if m[1] == "HIGH" else "#d29922"), (" " + m[2], bold, "#e6edf3"),
                     (m[3], font, "#c9d1d9")]
        else:
            parts = [(line, font, "#c9d1d9")]
        for text, f, fill in parts:
            d.text((x, y), text, font=f, fill=fill)
            x += d.textlength(text, font=f)
        if cursor and i == len(lines) - 1:
            d.rectangle((x, y, x + 9, y + 17), fill="#6e7681")
        y += LINE
    return img


def animate(steps, out):
    frames, times = [], []

    def add(lines, ms, cursor=False):
        frames.append(frame(lines, cursor))
        times.append(ms)

    for command, output in steps:
        add(["$ "], 500, True)
        for i in range(2, len(command) + 2, 2):
            add(["$ " + command[:i]], 40, True)
        add(["$ " + command], 350)
        shown = ["$ " + command]
        for block in re.split(r"(?<=\n)\n", output):
            shown += block.rstrip("\n").split("\n") + [""]
            add(shown, 60)
        add(shown + ["$ "], 2660, True)
    times[-1] = 5000
    # one palette for all frames, taken from three of them side by side
    sheet = Image.new("RGB", (W, H * 3))
    for i, f in enumerate((frames[len(frames) // 3], frames[len(frames) // 2], frames[-1])):
        sheet.paste(f, (0, i * H))
    palette = sheet.quantize(64)
    small = [f.quantize(palette=palette, dither=Image.Dither.NONE) for f in frames]
    small[0].save(out, save_all=True, append_images=small[1:], duration=times, loop=0, optimize=False)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--hushhound", required=True, type=pathlib.Path)
    a = ap.parse_args()
    rng = random.Random(7)
    with tempfile.TemporaryDirectory() as tmp:
        base = pathlib.Path(tmp)

        shop = Repo(base, "shop", "Ada", a.hushhound.resolve())
        head = "import os\n\nDEBUG = False\nGITHUB_TOKEN = "
        shop.write("settings.py", f'{head}"{github_token(rng)}"\n')
        shop.commit("add settings", "2026-12-21T14:44:46+03:00")
        shop.write("settings.py", head + 'os.environ["GITHUB_TOKEN"]\n')
        shop.commit("read the token from the environment", "2026-12-21T15:02:10+03:00")
        shop.run("hushhound", "install-hook")
        cat = shop.run("cat", "settings.py")
        found = expect(shop.run("hushhound", "history"), "github-pat", "1 finding(s)")
        shop.write(".env", f"DATABASE_URL=postgres://shop:{rand(rng, 18)}@db.acme.io/shop\n")
        shop.run("git", "add", ".env")
        blocked = expect(shop.run("git", "commit", "-m", "add database url"), "url-credentials", "commit blocked")
        print(f"$ hushhound history\n{found}\n\n$ git add .env\n$ git commit -m \"add database url\"\n{blocked}\n")
        animate([("cat settings.py", cat), ("hushhound history", found),
                 ("git add .env && git commit -m 'add database url'", blocked)], ROOT / "docs/demo.gif")

        demo = Repo(base, "demo", "demo", a.hushhound.resolve())
        digits = "0123456789"
        demo.write("app/config.py", "import os\n\nDEBUG = False\n"
                   f'STRIPE_KEY = "{"sk" + "_live_" + rand(rng, 24)}"\n'
                   f'SLACK_TOKEN = "{"xox" + "b-"}{rand(rng, 12, digits)}-{rand(rng, 12, digits)}-{rand(rng, 24)}"\n')
        demo.write("app/deploy.sh", "#!/bin/sh\n"
                   f'export AWS_ACCESS_KEY_ID={"AK" + "IA"}{rand(rng, 16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")}\n'
                   f"export AWS_SECRET_ACCESS_KEY={rand(rng, 40, ALNUM + '/+')}\n")
        demo.write("app/settings.yml", f'db:\n  host: db.internal\n  password: "{rand(rng, 17)}"\n')
        demo.write("app/notify.py", f'OPENAI_API_KEY = "{"sk" + "-proj-"}{rand(rng, 50)}{"T3Blbk" + "FJ"}{rand(rng, 46)}"\n')
        demo.commit("first version", "2026-12-22T10:25:20+03:00")
        (demo.dir / "app/notify.py").unlink()
        demo.commit("remove notifications", "2026-12-22T10:31:02+03:00")
        demo.commit("fix a typo", "2026-12-22T10:36:19+03:00")
        demo.commit("release", "2026-12-22T10:40:41+03:00")
        demo.run("hushhound", "install-hook")
        scan = expect(demo.run("hushhound", "scan"), "5 finding(s)")
        history = expect(demo.run("hushhound", "history"), "6 finding(s)", "openai-api-key")
        blocks = history.split("\n\n")
        history = "\n\n".join([b for b in blocks if "openai-api-key" in b] + blocks[-1:])
        markdown = expect(demo.run("hushhound", "history", "--format", "markdown"), "6 finding(s)")
        demo.write(".env", f"GITHUB_TOKEN={github_token(rng)}\n")
        demo.run("git", "add", ".env")
        hook = expect(demo.run("git", "commit", "-m", "add env"), "github-pat", "commit blocked")
        shoot({
            "scan": (1040, terminal("~/demo — hushhound scan", "hushhound scan", scan)),
            "history": (1040, terminal("~/demo — hushhound history", "hushhound history", history,
                                       "# app/notify.py was deleted two commits ago; only its finding is shown")),
            "hook": (1040, terminal("~/demo — git commit", 'git add .env && git commit -m "add env"', hook)),
            "summary": (1140, summary(markdown)),
        }, ROOT / "docs/screens")


if __name__ == "__main__":
    main()
