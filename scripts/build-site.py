#!/usr/bin/env python3
"""Builds the project site (GitHub Pages) from README.md and `hushhound rules --format json`.

    go build -o hushhound . && ./hushhound rules --format json > rules.json
    python3 scripts/build-site.py --rules rules.json --out _site

README.md stays the single source: every page except the landing page is README sections
rendered to HTML, so the site cannot drift from it. Standard library only; the Markdown
renderer below covers the subset README.md uses (headings, paragraphs, lists, tables, fenced
code, block quotes, inline HTML, <details>).
"""
import argparse, html, json, pathlib, re, shutil

ROOT = pathlib.Path(__file__).resolve().parent.parent
REPO = "https://github.com/shizukaprotect/hushhound"
BLOB = REPO + "/blob/main/"

# Which README sections go on which page. "#anchor" links are rewritten to the page that
# holds the heading.
PAGES = {
    "docs.html": ["Install", "Commands", "Pre-commit hook", "GitHub Action", "Configuration",
                  "How it works", "Found a secret?"],
    "rules.html": ["Rules"],
    "benchmark.html": ["Benchmark"],
}


# ---------------------------------------------------------------- markdown

def slug(text):
    t = re.sub(r"<[^>]+>", "", text).strip().lower()
    t = re.sub(r"[^\w\- ]", "", t)
    return t.replace(" ", "-")


TAG = re.compile(r"</?[a-zA-Z][^<>]*>")


def inline(text, link):
    """Code spans, inline HTML, links, images, bold and italics."""
    codes = []

    def stash(m):
        codes.append("<code>" + html.escape(m.group(1)) + "</code>")
        return f"\x00{len(codes) - 1}\x00"

    p = re.sub(r"`([^`]+)`", stash, text)
    seg, last = [], 0
    for m in TAG.finditer(p):  # keep inline tags, escape the rest
        seg.append(html.escape(p[last:m.start()], quote=False))
        seg.append(fix_tag(m.group(0), link))
        last = m.end()
    seg.append(html.escape(p[last:], quote=False))
    s = "".join(seg)
    s = re.sub(r"!\[([^\]]*)\]\(([^)\s]+)\)", lambda m: f'<img src="{link(m.group(2))}" alt="{m.group(1)}">', s)
    s = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)", lambda m: f'<a href="{link(m.group(2))}">{m.group(1)}</a>', s)
    s = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", s)
    s = re.sub(r"(?<![\w*])\*(?!\s)(.+?)(?<!\s)\*(?![\w*])", r"<em>\1</em>", s)
    return re.sub(r"\x00(\d+)\x00", lambda m: codes[int(m.group(1))], s)


def fix_tag(tag, link):
    return re.sub(r'\b(src|href|srcset)="([^"]*)"', lambda m: f'{m.group(1)}="{link(m.group(2))}"', tag)


def render(md, link):
    lines = md.split("\n")
    out, i = [], 0
    while i < len(lines):
        line = lines[i]
        s = line.strip()
        if not s:
            i += 1
            continue
        if s.startswith("```"):
            lang = s[3:].strip()
            j = i + 1
            while j < len(lines) and not lines[j].strip().startswith("```"):
                j += 1
            code = html.escape("\n".join(lines[i + 1:j]))
            cls = f' class="lang-{lang}"' if lang else ""
            out.append(f'<div class="code"><button class="copy" type="button" aria-label="Copy">Copy</button><pre><code{cls}>{code}</code></pre></div>')
            i = j + 1
            continue
        m = re.match(r"(#{2,4}) (.*)", s)
        if m:
            level, text = len(m.group(1)), m.group(2)
            out.append(f'<h{level} id="{slug(text)}">{inline(text, link)}</h{level}>')
            i += 1
            continue
        if s.startswith("|"):
            rows = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                rows.append([c.strip() for c in lines[i].strip().strip("|").split("|")])
                i += 1
            align = ["left"] * len(rows[0])
            if len(rows) > 1 and all(re.fullmatch(r":?-+:?", c) for c in rows[1]):
                align = ["center" if c.startswith(":") and c.endswith(":") else "right" if c.endswith(":") else "left" for c in rows[1]]
                rows = [rows[0]] + rows[2:]
            head = "".join(f'<th style="text-align:{a}">{inline(c, link)}</th>' for c, a in zip(rows[0], align))
            body = "".join("<tr>" + "".join(f'<td style="text-align:{a}">{inline(c, link)}</td>' for c, a in zip(r, align)) + "</tr>" for r in rows[1:])
            out.append(f'<div class="table"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>')
            continue
        if s.startswith(">"):
            buf = []
            while i < len(lines) and lines[i].strip().startswith(">"):
                buf.append(lines[i].strip()[1:].strip())
                i += 1
            out.append(f'<blockquote><p>{inline(" ".join(buf), link)}</p></blockquote>')
            continue
        if re.match(r"(- |\d+\. )", s):
            ordered = bool(re.match(r"\d+\. ", s))
            items = []
            while i < len(lines):
                t = lines[i]
                if re.match(r"\s*(- |\d+\. )", t) and (len(t) - len(t.lstrip())) == 0:
                    items.append(re.sub(r"^(- |\d+\. )", "", t.strip()))
                elif t.startswith("  ") and t.strip() and items:
                    items[-1] += " " + t.strip()
                else:
                    break
                i += 1
            tag = "ol" if ordered else "ul"
            out.append(f"<{tag}>" + "".join(f"<li>{inline(it, link)}</li>" for it in items) + f"</{tag}>")
            continue
        if s.startswith("<") and not s.startswith("<img") and not s.startswith("<code"):
            # a block of raw HTML, up to a blank line
            buf = []
            while i < len(lines) and lines[i].strip():
                buf.append(lines[i])
                i += 1
            out.append(fix_tag_block("\n".join(buf), link))
            continue
        buf = []
        while i < len(lines) and lines[i].strip() and not re.match(r"\s*(```|#{2,4} |\||>|- |\d+\. )", lines[i]):
            buf.append(lines[i].strip())
            i += 1
        out.append(f"<p>{inline(' '.join(buf), link)}</p>")
    return "\n".join(out)


def fix_tag_block(block, link):
    def one(m):
        tag = m.group(0)
        tag = fix_tag(tag, link)
        return tag
    # inline markdown inside summary/p blocks, then fix src/href
    return TAG.sub(one, block) if "<summary>" not in block else inline(block, link)


# ---------------------------------------------------------------- pages

def sections(readme):
    """README.md split at ## headings: {title: markdown including the heading}."""
    out, cur, buf = {}, None, []
    for line in readme.split("\n"):
        m = re.match(r"## (.*)", line)
        if m:
            if cur:
                out[cur] = "\n".join(buf)
            cur, buf = m.group(1).strip(), [line]
        elif cur:
            buf.append(line)
    if cur:
        out[cur] = "\n".join(buf)
    return out


def anchors_by_page(secs):
    where = {}
    for page, titles in PAGES.items():
        for t in titles:
            for m in re.finditer(r"^#{2,4} (.*)$", secs.get(t, ""), re.M):
                where[slug(m.group(1))] = page
    return where


def make_link(page, where):
    def link(url):
        if url.startswith("#"):
            target = where.get(url[1:])
            return url if target in (None, page) else target + url
        if re.match(r"[a-z]+:", url) or url.startswith("//"):
            return url
        if url.startswith("docs/"):
            return url
        return BLOB + url
    return link


NAV = [("index.html", "Home"), ("docs.html", "Docs"), ("rules.html", "Rules"), ("benchmark.html", "Benchmark")]


def layout(page, title, body, version, description, toc=""):
    nav = "".join(f'<a href="{href}"{" aria-current=\"page\"" if href == page else ""}>{name}</a>' for href, name in NAV)
    aside = f'<aside class="toc" aria-label="On this page"><p class="toc-title">On this page</p>{toc}</aside>' if toc else ""
    main_cls = "doc" if toc else "wide"
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<meta name="description" content="{html.escape(description)}">
<meta property="og:title" content="{html.escape(title)}">
<meta property="og:description" content="{html.escape(description)}">
<meta property="og:image" content="https://shizukaprotect.github.io/hushhound/docs/banner.png">
<meta name="twitter:card" content="summary_large_image">
<link rel="icon" href="favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="style.css">
<script src="app.js" defer></script>
</head>
<body>
<a class="skip" href="#content">Skip to content</a>
<header class="top">
  <div class="bar">
    <a class="brand" href="index.html"><img src="favicon.svg" alt="" width="26" height="26"><span>hushhound</span></a>
    <button class="menu" type="button" aria-expanded="false" aria-controls="nav" aria-label="Menu"><span></span><span></span></button>
    <nav id="nav">{nav}<a class="gh" href="{REPO}">GitHub</a></nav>
  </div>
</header>
<div class="page {main_cls}">
{aside}
<main id="content">
{body}
</main>
</div>
<footer class="foot">
  <p>hushhound v{version} · MIT · <a href="{REPO}">source</a> · <a href="{REPO}/releases/latest">releases</a> · <a href="{REPO}/blob/main/CHANGELOG.md">changelog</a> · <a href="{REPO}/security/policy">security</a></p>
  <p style="font-size:12px">Dog icon: "Sniffing dog" by <a href="https://game-icons.net/1x1/delapouite/sniffing-dog.html">Delapouite</a>, <a href="https://creativecommons.org/licenses/by/3.0/">CC BY 3.0</a>, recolored.</p>
</footer>
</body>
</html>
"""


def toc_for(md):
    items = []
    for m in re.finditer(r"^(#{2,3}) (.*)$", md, re.M):
        lvl, text = len(m.group(1)), m.group(2)
        plain = re.sub(r"`", "", re.sub(r"<[^>]+>", "", text))
        items.append(f'<a class="l{lvl}" href="#{slug(text)}">{html.escape(plain)}</a>')
    return "".join(items)


def why_cards(md, link):
    cards = []
    for m in re.finditer(r'^- <img src="docs/icons/([\w-]+)\.svg"[^>]*> \*\*(.+?)\*\* (.*)$', md, re.M):
        icon, title, text = m.groups()
        cards.append(f'<div class="card"><span class="icowrap"><img class="ico" src="docs/icons/{icon}.svg" alt="" width="22" height="22"></span><h3>{inline(title, link)}</h3><p>{inline(text, link)}</p></div>')
    return '<div class="cards">' + "".join(cards) + "</div>"


def install_tabs(version):
    v = version
    tabs = [
        ("macOS", "brew tap shizukaprotect/hushhound https://github.com/shizukaprotect/hushhound\nbrew install hushhound"),
        ("Linux", f"curl -sSL https://github.com/shizukaprotect/hushhound/releases/download/v{v}/hushhound_{v}_linux_amd64.tar.gz | tar -xz\nsudo install hushhound_{v}_linux_amd64/hushhound /usr/local/bin/"),
        ("Windows", "scoop bucket add hushhound https://github.com/shizukaprotect/hushhound\nscoop install hushhound"),
        ("Go", "go install github.com/shizukaprotect/hushhound@latest"),
        ("Docker", 'docker run --rm -v "$PWD:/repo" ghcr.io/shizukaprotect/hushhound history'),
        ("GitHub Action", "- uses: actions/checkout@v7\n  with:\n    fetch-depth: 0\n- uses: shizukaprotect/hushhound@v0\n  with:\n    mode: history"),
    ]
    btns = "".join(f'<button role="tab" type="button" aria-selected="{"true" if i == 0 else "false"}" aria-controls="tab-{i}" id="tabbtn-{i}" tabindex="{0 if i == 0 else -1}">{n}</button>' for i, (n, _) in enumerate(tabs))
    panels = "".join(f'<div class="code" role="tabpanel" id="tab-{i}" aria-labelledby="tabbtn-{i}"{"" if i == 0 else " hidden"}><button class="copy" type="button" aria-label="Copy">Copy</button><pre><code>{html.escape(c)}</code></pre></div>' for i, (_, c) in enumerate(tabs))
    return f'<div class="tabs"><div role="tablist" aria-label="Install">{btns}</div>{panels}<p class="more">Checksums, ARM builds and provenance: <a href="docs.html#install">installation guide</a>.</p></div>'


def recall_chart(bench):
    rows = sorted(bench["creddata"], key=lambda r: -r["recall"])
    bars = []
    for r in rows:
        w = r["recall"] * 100
        mine = " mine" if r["tool"].startswith("hushhound") else ""
        bars.append(f'<div class="brow{mine}"><span class="bname">{html.escape(r["tool"])}</span><span class="btrack"><span class="bfill" style="width:{w:.1f}%"></span></span><span class="bval">{r["recall"]:.0%}</span></div>')
    return '<div class="bars" role="img" aria-label="Share of CredData credentials found on held-out repositories">' + "".join(bars) + "</div>"


def index_page(secs, link, version, bench):
    why = secs.get("Why hushhound", "")
    quick = secs.get("Quick start", "").split("\n", 1)[1]
    return f"""
<section class="hero">
  <p class="eyebrow">Open-source secret scanner · v{version}</p>
  <h1>Find leaked keys <span>before anyone else does.</span></h1>
  <p class="lead">hushhound scans your files, every commit of your git history and the commit you are about to make for API keys, tokens, private keys and passwords. 254 rules, a built-in classifier for the rest, one binary. It uses the network only when you ask it to check keys with <code>--verify</code>.</p>
  <div class="cta">
    <a class="btn primary" href="#install">Install</a>
    <a class="btn" href="docs.html">Read the docs</a>
    <a class="btn ghost" href="{REPO}">Star on GitHub</a>
  </div>
</section>
<section id="install" class="band">
  <h2>Install</h2>
  {install_tabs(version)}
</section>
<section class="band">
  <h2>See it work</h2>
  <img class="demo" src="docs/demo.gif" alt="hushhound finds a token in git history that a later commit removed, then blocks a commit that adds a .env file" width="940" height="372" loading="lazy">
</section>
<section class="band">
  <h2>Interface</h2>
  <div class="shots">
    <figure><img src="docs/screens/scan.png" alt="hushhound scan output: Stripe, Slack and AWS keys found, secrets redacted" width="1040" height="748" loading="lazy"><figcaption><b>Scan files.</b> Every finding with its rule and fingerprint; the secret itself is redacted.</figcaption></figure>
    <figure><img src="docs/screens/history.png" alt="hushhound history output: an OpenAI key found in a file deleted two commits ago" width="1040" height="328" loading="lazy"><figcaption><b>Scan history.</b> A key deleted two commits ago is still in git, reported at the commit that added it.</figcaption></figure>
    <figure><img src="docs/screens/hook.png" alt="A git commit blocked by the hushhound pre-commit hook because of a .env file" width="1040" height="445" loading="lazy"><figcaption><b>Block the commit.</b> The pre-commit hook stops a <code>.env</code> file before it is committed.</figcaption></figure>
    <figure class="wide"><img src="docs/screens/summary.png" alt="hushhound findings table in a GitHub Actions job summary" width="1140" height="415" loading="lazy"><figcaption><b>GitHub Actions.</b> The Action writes a findings table to the job summary.</figcaption></figure>
  </div>
  <p style="font-size:14px;color:var(--muted)">Screenshots from a demo repository with made-up keys.</p>
</section>
<section class="band">
  <h2>Why hushhound</h2>
  {why_cards(why, link)}
</section>
<section class="band split">
  <div>
    <h2>Finds the most credentials</h2>
    <p>On 106 repositories of Samsung's hand-labeled <a href="benchmark.html#independent-samsung-creddata">CredData benchmark</a> that its classifier never saw, hushhound finds 2.1 times as many credentials as the next scanner at the same precision, and 2.8 times as many in audit mode (<code>--ml all</code>).</p>
    <p><a class="btn" href="benchmark.html">Full benchmark</a></p>
  </div>
  <div>{recall_chart(bench)}</div>
</section>
<section class="band">
  <h2>Quick start</h2>
  {render(quick, link)}
</section>
"""


def rules_page(secs, link, rules):
    rows = []
    for r in rules:
        flags = []
        if r.get("checksum"):
            flags.append('<span class="tag ok">checksum</span>')
        if r.get("verifiable"):
            flags.append('<span class="tag live">--verify</span>')
        if r["kind"] != "content":
            flags.append(f'<span class="tag">{r["kind"]}</span>')
        rows.append(f'<tr data-sev="{r["severity"]}" data-text="{html.escape((r["id"] + " " + r["description"]).lower())}"><td><code>{html.escape(r["id"])}</code></td><td>{html.escape(r["description"])} {"".join(flags)}</td><td><span class="sev {r["severity"]}">{r["severity"]}</span></td></tr>')
    counts = {s: sum(1 for r in rules if r["severity"] == s) for s in ("high", "medium", "low")}
    intro = render(secs.get("Rules", ""), link)
    return f"""
{intro}
<h2 id="all-rules">All rules</h2>
<div class="filters">
  <input id="q" type="search" placeholder="Search {len(rules)} rules: stripe, aws, private key…" aria-label="Search rules" autocomplete="off">
  <div class="chips" role="group" aria-label="Severity">
    <button type="button" class="chip" aria-pressed="true" data-sev="all">All</button>
    <button type="button" class="chip" aria-pressed="false" data-sev="high">High {counts['high']}</button>
    <button type="button" class="chip" aria-pressed="false" data-sev="medium">Medium {counts['medium']}</button>
    <button type="button" class="chip" aria-pressed="false" data-sev="low">Low {counts['low']}</button>
  </div>
</div>
<p class="count" id="count" aria-live="polite">{len(rules)} rules</p>
<div class="table"><table id="rules"><thead><tr><th>ID</th><th>Finds</th><th>Severity</th></tr></thead><tbody>{"".join(rows)}</tbody></table></div>
"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rules", required=True)
    ap.add_argument("--out", default="_site")
    a = ap.parse_args()

    readme = (ROOT / "README.md").read_text()
    version = (ROOT / "VERSION").read_text().strip()
    rules = json.loads(pathlib.Path(a.rules).read_text())
    bench = json.loads((ROOT / "site" / "benchmarks.json").read_text())
    secs = sections(readme)
    missing = [t for ts in PAGES.values() for t in ts if t not in secs] + [t for t in ("Why hushhound", "Quick start") if t not in secs]
    if missing:
        raise SystemExit(f"README.md has no section {missing}; update PAGES in scripts/build-site.py")
    where = anchors_by_page(secs)
    for t in ("Why hushhound", "Quick start"):
        for m in re.finditer(r"^#{2,4} (.*)$", secs[t], re.M):
            where.setdefault(slug(m.group(1)), "index.html")

    out = pathlib.Path(a.out)
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    shutil.copytree(ROOT / "docs", out / "docs")
    for f in ("style.css", "app.js", "favicon.svg", "404.html"):
        shutil.copy(ROOT / "site" / f, out / f)
    (out / ".nojekyll").write_text("")

    desc = "Fast open-source secret scanner for code, git history and commits: 254 rules, a machine-learning classifier, key verification, one binary."
    pages = {
        "index.html": ("hushhound: find leaked keys before anyone else does", index_page(secs, make_link("index.html", where), version, bench), ""),
    }
    docs_md = "\n\n".join(secs[t] for t in PAGES["docs.html"])
    pages["docs.html"] = ("Documentation · hushhound", "<h1>Documentation</h1>\n" + render(docs_md, make_link("docs.html", where)), toc_for(docs_md))
    pages["rules.html"] = ("Rules · hushhound", rules_page(secs, make_link("rules.html", where), rules), "")
    bench_md = secs["Benchmark"]
    pages["benchmark.html"] = ("Benchmark · hushhound", render(bench_md, make_link("benchmark.html", where)), toc_for(bench_md))
    for name, (title, body, toc) in pages.items():
        (out / name).write_text(layout(name, title, body, version, desc, toc))
    sitemap = "".join(f"<url><loc>https://shizukaprotect.github.io/hushhound/{n if n != 'index.html' else ''}</loc></url>" for n in pages)
    (out / "sitemap.xml").write_text(f'<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{sitemap}</urlset>\n')
    (out / "robots.txt").write_text("User-agent: *\nAllow: /\nSitemap: https://shizukaprotect.github.io/hushhound/sitemap.xml\n")
    print(f"built {len(pages)} pages into {out}")


if __name__ == "__main__":
    main()
