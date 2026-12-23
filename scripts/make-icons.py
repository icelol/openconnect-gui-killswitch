#!/usr/bin/env python3
"""Draw the application icon (a padlock inside a state ring) and write every
file the builds use: the macOS .icns, the Windows .ico and the PNG in the Qt
resources. Needs ImageMagick (`magick`) and, for the .icns, macOS `iconutil`.

    python3 scripts/make-icons.py            # rewrite the icon files
    python3 scripts/make-icons.py --preview DIR   # only write PNG previews
"""
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
TILE = '#111827'
RING = '#34d399'
LOCK = '#ffffff'


def svg(size, margin, simple):
    """The drawing in a 112-unit tile. `margin` is the transparent border as a
    share of the canvas (macOS icons leave about a tenth on each side);
    `simple` drops the keyhole and thickens everything for 32 px and below."""
    tile = size * (1 - 2 * margin)
    k = tile / 112.0
    o = size * margin

    def x(v):
        return round(o + (v - 4) * k, 3)

    def n(v):
        return round(v * k, 3)

    if simple:
        ring_r, ring_w = 40, 10
        shackle = (46.5, 57, 49.5, 13.5, 9)   # x, y bottom, y top, radius, stroke
        body = (37, 55, 46, 33, 7)            # x, y, w, h, rx
        keyhole = None
    else:
        ring_r, ring_w = 42, 6
        shackle = (49, 58, 51, 11, 6)
        body = (41, 57, 38, 29, 7)
        keyhole = (60, 71, 4.5)
    sx, sy_bottom, sy_top, sr, sw = shackle
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{size}" height="{size}" viewBox="0 0 {size} {size}">',
        f'<rect x="{x(4)}" y="{x(4)}" width="{n(112)}" height="{n(112)}" rx="{n(26)}" fill="{TILE}"/>',
        f'<circle cx="{x(60)}" cy="{x(60)}" r="{n(ring_r)}" fill="none" stroke="{RING}" stroke-width="{n(ring_w)}"/>',
        f'<path d="M{x(sx)} {x(sy_bottom)} V{x(sy_top)} a{n(sr)} {n(sr)} 0 0 1 {n(2 * sr)} 0 V{x(sy_bottom)}" '
        f'fill="none" stroke="{LOCK}" stroke-width="{n(sw)}" stroke-linecap="round"/>',
        f'<rect x="{x(body[0])}" y="{x(body[1])}" width="{n(body[2])}" height="{n(body[3])}" rx="{n(body[4])}" fill="{LOCK}"/>',
    ]
    if keyhole:
        parts.append(f'<circle cx="{x(keyhole[0])}" cy="{x(keyhole[1])}" r="{n(keyhole[2])}" fill="{TILE}"/>')
    parts.append('</svg>')
    return '\n'.join(parts) + '\n'


def render(work, name, size, margin):
    """Draw at four times the size and scale down: cleaner edges than the
    renderer's own anti-aliasing at 16 px."""
    scale = 4 if size < 256 else 2 if size < 1024 else 1
    source = work / f'{name}.svg'
    source.write_text(svg(size * scale, margin, size <= 32))
    target = work / f'{name}.png'
    subprocess.run(['magick', '-background', 'none', str(source), '-resize', f'{size}x{size}',
                    '-strip', '-depth', '8', '-define', 'png:color-type=6', str(target)], check=True)
    return target


# The icon next to the clock, one picture per state. Windows shows it in
# colour on a disc of its own, so it reads on a light and on a dark taskbar.
# macOS gets template pictures (black with transparency; the system colours
# them): a dim ring with an outlined padlock when nothing is connected, a full
# ring with a solid padlock when the VPN is up, a solid disc with the padlock
# cut out when the network is blocked.
TRAY_SIZE = 256
TRAY_STATES = {'disconnected': '#8b93a1', 'connected': RING, 'blocked': '#ef4444'}


def padlock(c, stroke, fill, hollow=False):
    """The simplified padlock around the centre c of a 112-unit drawing."""
    left, top = c - 23, c - 5
    body = (f'<rect x="{left + 3.5}" y="{top + 3.5}" width="39" height="26" rx="5" fill="none" stroke="{stroke}" stroke-width="7"/>'
            if hollow else f'<rect x="{left}" y="{top}" width="46" height="33" rx="7" fill="{fill}"/>')
    return (f'<path d="M{c - 13.5} {c - 3} V{c - 10.5} a13.5 13.5 0 0 1 27 0 V{c - 3}" fill="none" '
            f'stroke="{stroke}" stroke-width="9" stroke-linecap="round"/>' + body)


def tray_svg(kind, state, layer=None):
    head = f'<svg xmlns="http://www.w3.org/2000/svg" width="{TRAY_SIZE * 2}" height="{TRAY_SIZE * 2}" viewBox="0 0 112 112">'
    if kind == 'win':
        dim = state == 'disconnected'
        lock = '#c3c8d0' if dim else LOCK
        return (head + f'<circle cx="56" cy="56" r="55" fill="{TILE}"/>'
                f'<circle cx="56" cy="56" r="42" fill="none" stroke="{TRAY_STATES[state]}" stroke-width="11"/>'
                + padlock(56, lock, lock) + '</svg>\n')
    black = '#000000'
    if state == 'blocked':  # two layers, the second one is cut out of the first
        return head + (f'<circle cx="56" cy="56" r="52" fill="{black}"/>' if layer == 'disc'
                       else padlock(56, black, black)) + '</svg>\n'
    if state == 'connected':
        return (head + f'<circle cx="56" cy="56" r="45" fill="none" stroke="{black}" stroke-width="10"/>'
                + padlock(56, black, black) + '</svg>\n')
    return (head + f'<circle cx="56" cy="56" r="45" fill="none" stroke="{black}" stroke-opacity="0.45" stroke-width="10"/>'
            + padlock(56, black, black, hollow=True) + '</svg>\n')


def render_tray(work, kind, state):
    def draw(name, text):
        source = work / f'{name}.svg'
        source.write_text(text)
        target = work / f'{name}.png'
        subprocess.run(['magick', '-background', 'none', str(source), '-resize', f'{TRAY_SIZE}x{TRAY_SIZE}',
                        '-strip', '-depth', '8', '-define', 'png:color-type=6', str(target)], check=True)
        return target
    name = f'tray-{kind}-{state}'
    if kind == 'mac' and state == 'blocked':
        disc = draw(name + '-disc', tray_svg(kind, state, 'disc'))
        lock = draw(name + '-lock', tray_svg(kind, state, 'lock'))
        target = work / f'{name}.png'
        subprocess.run(['magick', str(disc), str(lock), '-compose', 'DstOut', '-composite',
                        '-strip', '-depth', '8', '-define', 'png:color-type=6', str(target)], check=True)
        return target
    return draw(name, tray_svg(kind, state))


def main():
    preview = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 and sys.argv[1] == '--preview' else None
    with tempfile.TemporaryDirectory() as tmp:
        work = pathlib.Path(tmp)
        if preview:
            preview.mkdir(parents=True, exist_ok=True)
            for kind in ('win', 'mac'):
                for state in TRAY_STATES:
                    shutil.copy(render_tray(work, kind, state), preview / f'tray-{kind}-{state}.png')
            for size in (1024, 256, 64, 32, 16):
                shutil.copy(render(work, f'mac-{size}', size, 0.0977), preview / f'mac-{size}.png')
                shutil.copy(render(work, f'win-{size}', size, 0.02), preview / f'win-{size}.png')
            return
        # macOS: the tile leaves the margin the system's own icons leave.
        iconset = work / 'app.iconset'
        iconset.mkdir()
        for points in (16, 32, 128, 256, 512):
            for factor in (1, 2):
                px = points * factor
                suffix = '' if factor == 1 else '@2x'
                shutil.copy(render(work, f'mac-{px}', px, 0.0977), iconset / f'icon_{points}x{points}{suffix}.png')
        subprocess.run(['iconutil', '--convert', 'icns', str(iconset), '-o',
                        str(ROOT / 'src/Resources/mono_lock.icns')], check=True)
        # Windows and the window icon of the interface: the tile fills the canvas.
        sizes = (256, 128, 64, 48, 32, 24, 20, 16)
        pngs = [str(render(work, f'win-{size}', size, 0.02)) for size in sizes]
        subprocess.run(['magick', *pngs, str(ROOT / 'src/openconnect-gui.ico')], check=True)
        shutil.copy(render(work, 'window', 512, 0.02), ROOT / 'src/Resources/mono_lock.png')
        for state in TRAY_STATES:
            shutil.copy(render_tray(work, 'win', state), ROOT / f'src/images/network-{state}.png')
            shutil.copy(render_tray(work, 'mac', state), ROOT / f'src/images/+mac/network-{state}.png')
    print('wrote src/Resources/mono_lock.icns, src/openconnect-gui.ico, src/Resources/mono_lock.png, src/images/network-*.png')


if __name__ == '__main__':
    main()
