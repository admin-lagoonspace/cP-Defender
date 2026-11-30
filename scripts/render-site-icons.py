#!/usr/bin/env python3
"""
Render the marketing site's raster icons from its SVGs.

The PNGs and the ICO are build output. Editing one by hand is how a site ends
up with a favicon that no longer matches its logo, so this is the only thing
that writes them:

    python/python.exe scripts/render-site-icons.py

How: headless Chrome (or Edge) screenshots each SVG once at 512x512 with a
transparent background, and Pillow downsamples that master to each size.
One rasterisation, many sizes, so every icon is the same drawing.

    from favicon.svg (whole-pixel bars at 16), violet/mint, transparent:
      favicon.png   32x32
      favicon.ico   16 + 32, each from the master, at website/favicon.ico
    from mark.svg, indigo/mint:
      mark-64.png   64x64    transparent
      icon-180.png  180x180  mark at 132, centred on the opaque page colour --
                             iOS ignores transparency and fills black

favicon.svg carries a prefers-color-scheme rule, and headless Chrome may
report a dark scheme, so the colours are written into a temporary copy and the
rule removed before anything is rasterised. The raster favicons cannot follow
the tab's scheme, so they use one violet that is 3:1 on light and dark tabs;
that violet is used nowhere else.

Not shipped, not run on the server. Needs Pillow (present in the
project-local python/ build) and a Chromium browser on this machine.
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile

from PIL import Image

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IMG = os.path.join(ROOT, "website", "assets", "img")
MASTER = 512
INDIGO, MINT, VIOLET = "#3a1fd1", "#00c08b", "#7c69ff"
# --alu in site.css; icon-180 is flattened onto it.
PAGE = (0xF2, 0xF1, 0xFF, 255)

BROWSERS = [
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    "google-chrome", "chromium", "chromium-browser",
]


def browser():
    for b in BROWSERS:
        if os.path.isfile(b) or shutil.which(b):
            return b
    sys.exit("no Chromium browser found to rasterise the SVG")


def substitute(svg, pattern, repl, what):
    """re.subn that refuses to match nothing: an unsubstituted colour would
    otherwise be rasterised in whatever scheme the browser reports."""
    out, n = re.subn(pattern, repl, svg, flags=re.S)
    if n == 0:
        sys.exit("%s: nothing to substitute -- the SVG changed shape" % what)
    return out


def explicit(name, top, scheme_rule):
    """The SVG's text with fixed colours and no scheme-dependent style."""
    with open(os.path.join(IMG, name), encoding="utf-8") as fh:
        svg = fh.read()
    if scheme_rule:
        svg = substitute(svg, r"<style>.*?</style>\s*", "", name + " <style>")
    svg = substitute(svg, 'fill="%s"' % INDIGO, 'fill="%s"' % top, name + " top bar")
    svg = substitute(svg, 'fill="%s"' % MINT, 'fill="%s"' % MINT, name + " bottom bar")
    if "@media" in svg or "<style" in svg:
        sys.exit("%s still has a style rule; its colours could follow the OS" % name)
    return svg


def render_master(tmp, name, svg):
    path = os.path.join(tmp, name)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(svg)
    page = os.path.join(tmp, name + ".html")
    with open(page, "w", encoding="utf-8") as fh:
        fh.write('<!doctype html><html><body style="margin:0;background:transparent">'
                 '<img src="file:///%s" width="%d" height="%d" style="display:block">'
                 '</body></html>' % (path.replace("\\", "/"), MASTER, MASTER))
    out = os.path.join(tmp, name + ".png")
    subprocess.run([
        browser(), "--headless=new", "--disable-gpu", "--hide-scrollbars",
        "--allow-file-access-from-files", "--force-device-scale-factor=1",
        "--default-background-color=00000000",
        "--window-size=%d,%d" % (MASTER, MASTER),
        "--user-data-dir=" + os.path.join(tmp, "profile"),
        "--screenshot=" + out, "file:///" + page.replace("\\", "/"),
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
    im = Image.open(out).convert("RGBA")
    if im.size != (MASTER, MASTER):
        im = im.crop((0, 0, MASTER, MASTER))
    # A blank screenshot means the SVG never loaded; refuse to write icons from it.
    if im.getextrema()[3][1] == 0:
        sys.exit("the browser produced an empty image -- %s did not render" % name)
    return im


def size(master, n):
    # An exact divisor is averaged block by block, so the favicon's whole-pixel
    # edges stay whole. LANCZOS would ring into the clear rows between the bars.
    how = Image.BOX if MASTER % n == 0 else Image.LANCZOS
    return master.resize((n, n), how)


def main():
    tmp = tempfile.mkdtemp(prefix="ss-icons-")
    try:
        # Both masters before any file is written.
        fav = render_master(tmp, "favicon.svg", explicit("favicon.svg", VIOLET, True))
        mark = render_master(tmp, "mark.svg", explicit("mark.svg", INDIGO, False))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    size(fav, 32).save(os.path.join(IMG, "favicon.png"), optimize=True)
    size(mark, 64).save(os.path.join(IMG, "mark-64.png"), optimize=True)

    flat = Image.new("RGBA", (180, 180), PAGE)
    flat.alpha_composite(size(mark, 132), (24, 24))
    flat.convert("RGB").save(os.path.join(IMG, "icon-180.png"), optimize=True)

    size(fav, 32).save(os.path.join(ROOT, "website", "favicon.ico"),
                       sizes=[(16, 16), (32, 32)], append_images=[size(fav, 16)])

    for p in ("assets/img/favicon.png", "assets/img/mark-64.png",
              "assets/img/icon-180.png", "favicon.ico"):
        full = os.path.join(ROOT, "website", p)
        print("%-24s %6d bytes" % (p, os.path.getsize(full)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
