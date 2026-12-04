#!/usr/bin/env python3
"""
Render the product's raster icons and logos from the marketing site's SVGs.

The app (WHM, cPanel and the standalone panel) shows the same "Switch S" mark
as serverscrub.com. The PNGs it ships are build output of this script and are
never edited by hand -- the old shield artwork was hand-made, which is how the
app and the site came to look like two companies' products:

    python/python.exe scripts/render-app-icons.py

Sources, read-only (website/ is the design source, not a target):

    website/assets/img/logo.svg     the lockup  (mark + "ServerScrub")
    website/assets/img/mark.svg     the mark
    website/assets/img/favicon.svg  the 16px-grid favicon drawing

Dark variants are the same drawings with the colours of
docs/design/logo-2026-11-29/round-2/13-*-dark.svg: lavender #b9adff for the top
bar and the word, mint #1fdca6 for the bottom bar. The knobs are cut-outs in
the source, so on navy they show navy -- which is what the dark design draws.
The light lockup's #3a1fd1 is 1.95:1 on navy and must never be shown there.

Outputs, with the sizes the installer and tests depend on:

    frontend/images/logo.png          lockup, light, 731x128, transparent
    frontend/images/logo-dark.png     lockup, dark,  731x128, transparent
    frontend/images/icon.png          mark, light, 512, transparent
    frontend/images/icon-dark.png     mark, dark,  512, transparent
    frontend/images/icon-64.png       mark, light, 64
    frontend/images/icon-64-dark.png  mark, dark,  64
    frontend/images/icon-32.png       favicon, 32, the site's tab violet
    frontend/images/icon-180.png      apple-touch, mark at 132 on --alu, opaque
    whm/serverscrub.png               WHM plugin list, 256 (its size since 4.x)
    cpanel/serverscrub/serverscrub.png  cPanel menu, EXACTLY 48x48 -- Jupiter
                                      silently draws nothing for anything larger

Every master is checked for being non-blank before anything is written, and
every output is re-opened and its dimensions checked after: a missing browser
or Pillow exits non-zero, it never leaves a zero-byte or stale PNG behind.

Not shipped, not run on the server. Needs Pillow (in the project-local
python/ build) and a Chromium browser on this machine.
"""

import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile

try:
    from PIL import Image
except ImportError:
    sys.exit("Pillow is not installed -- no icons were written")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SITE_IMG = os.path.join(ROOT, "website", "assets", "img")

# Re-use the site renderer's browser lookup, colour substitution and
# favicon handling, so the two scripts cannot drift into different drawings.
_spec = importlib.util.spec_from_file_location(
    "render_site_icons", os.path.join(ROOT, "scripts", "render-site-icons.py"))
site = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(site)

INDIGO, MINT = site.INDIGO, site.MINT          # light: #3a1fd1, #00c08b
LED, MINT_2 = "#b9adff", "#1fdca6"             # dark, from 13-*-dark.svg
ALU = (0xF2, 0xF1, 0xFF, 255)                  # --alu, for the opaque icon-180

MARK_MASTER = 512
# The lockup's viewBox is 182.65 x 32; 128 high keeps it sharp at 2x on the
# 64px login and splash, and the width follows the aspect ratio.
LOGO_H = 128
LOGO_W = int(round(182.65 * LOGO_H / 32))      # 731


def svg_source(name, dark):
    with open(os.path.join(SITE_IMG, name), encoding="utf-8") as fh:
        svg = fh.read()
    if dark:
        svg = site.substitute(svg, 'fill="%s"' % INDIGO, 'fill="%s"' % LED, name + " top bar/word")
        svg = site.substitute(svg, 'fill="%s"' % MINT, 'fill="%s"' % MINT_2, name + " bottom bar")
    else:
        # Confirm the source still has the shape this script expects.
        site.substitute(svg, 'fill="%s"' % INDIGO, 'fill="%s"' % INDIGO, name + " top bar")
        site.substitute(svg, 'fill="%s"' % MINT, 'fill="%s"' % MINT, name + " bottom bar")
    if "<style" in svg:
        sys.exit("%s has a style rule; its colours could follow the OS" % name)
    return svg


def render(tmp, tag, svg, w, h):
    """One headless-browser screenshot of the SVG at w x h, transparent."""
    path = os.path.join(tmp, tag + ".svg")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(svg)
    page = os.path.join(tmp, tag + ".html")
    with open(page, "w", encoding="utf-8") as fh:
        fh.write('<!doctype html><html><body style="margin:0;background:transparent">'
                 '<img src="file:///%s" width="%d" height="%d" style="display:block">'
                 '</body></html>' % (path.replace("\\", "/"), w, h))
    out = os.path.join(tmp, tag + ".png")
    subprocess.run([
        site.browser(), "--headless=new", "--disable-gpu", "--hide-scrollbars",
        "--allow-file-access-from-files", "--force-device-scale-factor=1",
        "--default-background-color=00000000",
        "--window-size=%d,%d" % (w, h),
        "--user-data-dir=" + os.path.join(tmp, "profile-" + tag),
        "--screenshot=" + out, "file:///" + page.replace("\\", "/"),
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
    im = Image.open(out).convert("RGBA")
    if im.size != (w, h):
        im = im.crop((0, 0, w, h))
    if im.getextrema()[3][1] == 0:
        sys.exit("the browser produced an empty image -- %s did not render" % tag)
    return im


def main():
    tmp = tempfile.mkdtemp(prefix="ss-app-icons-")
    try:
        # Every master before any file is written: a failure part-way through
        # must not leave half the icons new and half old.
        mark_l = render(tmp, "mark-light", svg_source("mark.svg", False), MARK_MASTER, MARK_MASTER)
        mark_d = render(tmp, "mark-dark", svg_source("mark.svg", True), MARK_MASTER, MARK_MASTER)
        logo_l = render(tmp, "logo-light", svg_source("logo.svg", False), LOGO_W, LOGO_H)
        logo_d = render(tmp, "logo-dark", svg_source("logo.svg", True), LOGO_W, LOGO_H)
        fav = site.render_master(tmp, "favicon.svg", site.explicit("favicon.svg", site.VIOLET, True))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    img = lambda *p: os.path.join(ROOT, "frontend", "images", *p)
    outputs = [
        (img("logo.png"), logo_l, (LOGO_W, LOGO_H)),
        (img("logo-dark.png"), logo_d, (LOGO_W, LOGO_H)),
        (img("icon.png"), mark_l, (512, 512)),
        (img("icon-dark.png"), mark_d, (512, 512)),
        (img("icon-64.png"), site.size(mark_l, 64), (64, 64)),
        (img("icon-64-dark.png"), site.size(mark_d, 64), (64, 64)),
        (img("icon-32.png"), site.size(fav, 32), (32, 32)),
        (os.path.join(ROOT, "whm", "serverscrub.png"), site.size(mark_l, 256), (256, 256)),
        (os.path.join(ROOT, "cpanel", "serverscrub", "serverscrub.png"),
         mark_l.resize((48, 48), Image.LANCZOS), (48, 48)),
    ]
    flat = Image.new("RGBA", (180, 180), ALU)
    flat.alpha_composite(site.size(mark_l, 132), (24, 24))
    outputs.append((img("icon-180.png"), flat.convert("RGB"), (180, 180)))

    for path, im, dims in outputs:
        if im.size != dims:
            sys.exit("%s would be %dx%d, not %dx%d" % (path, im.size[0], im.size[1], dims[0], dims[1]))
        im.save(path, optimize=True)

    for path, _, dims in outputs:
        with Image.open(path) as check:
            if check.size != dims or check.format != "PNG":
                sys.exit("%s did not write as a %dx%d PNG" % (path, dims[0], dims[1]))
        print("%-40s %4dx%-4d %7d bytes" % (os.path.relpath(path, ROOT), dims[0], dims[1],
                                            os.path.getsize(path)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
