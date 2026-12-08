"""Encode product tours from browser captures (requires the optional Pillow package).

Run after WEBSSH_CAPTURE_ASSETS=1 product-captures.spec.js. No app data or
network access is used. Each frame is a real capture; transitions only crossfade.
ffmpeg then re-encodes every tour with one shared palette and only the changed
rectangle per frame, which keeps the GIFs a third to a half smaller. The theme
GIF cuts between its frames and has one palette per theme.
"""

import argparse
import shutil
import subprocess
import tempfile
from pathlib import Path

from PIL import Image


ROOT = Path(__file__).resolve().parents[1]
SIZE = (1280, 720)


def encode(paths, destination):
    stills = []
    for path in paths:
        with Image.open(path) as image:
            if image.width * 9 != image.height * 16:
                raise ValueError(f"Capture must be 16:9: {path.name}")
            stills.append(image.convert('RGB').resize(SIZE, Image.Resampling.LANCZOS))
    frames, durations = [], []
    for index, still in enumerate(stills):
        frames.append(still)
        durations.append(2600)
        following = stills[(index + 1) % len(stills)]
        for step in range(1, 6):
            frames.append(Image.blend(still, following, step / 6))
            durations.append(60)
    palette_frames = [image.quantize(colors=128) for image in frames]
    palette_frames[0].save(
        destination, save_all=True, append_images=palette_frames[1:],
        duration=durations, loop=0, disposal=2, optimize=False,
    )
    print(f"{destination.name}: {len(frames)} frames, {sum(durations) / 1000:.1f}s")


def compress(destination, colors):
    """Re-encode a GIF with one palette for all frames and frame differences."""
    with tempfile.TemporaryDirectory() as temporary:
        output = Path(temporary) / destination.name
        subprocess.run([
            'ffmpeg', '-y', '-loglevel', 'error', '-i', str(destination),
            '-vf', f'split[a][b];[a]palettegen=max_colors={colors}:stats_mode=diff[p];'
                   '[b][p]paletteuse=dither=none:diff_mode=rectangle',
            '-gifflags', '+transdiff', '-loop', '0', str(output),
        ], check=True)
        shutil.move(output, destination)
    print(f"{destination.name}: {destination.stat().st_size // 1024} KiB")


def encode_themes(paths, destination):
    """Show one theme after the other, each with a palette of its own.

    A palette shared by eleven themes turns their accent colours grey. Cuts
    instead of crossfades keep the file below the repository's size limit.
    """
    with tempfile.TemporaryDirectory() as temporary:
        sequence = Path(temporary)
        for index, source in enumerate(paths):
            with Image.open(source) as image:
                image.convert('RGB').resize(SIZE, Image.Resampling.LANCZOS).save(sequence / f'{index:02d}.png')
        subprocess.run([
            'ffmpeg', '-y', '-loglevel', 'error', '-framerate', '10/26',
            '-i', str(sequence / '%02d.png'),
            '-vf', 'split[a][b];[a]palettegen=max_colors=256:stats_mode=single:reserve_transparent=0[p];'
                   '[b][p]paletteuse=new=1:dither=none',
            '-gifflags', '-transdiff', '-final_delay', '260', '-loop', '0', str(destination),
        ], check=True)
    print(f"{destination.name}: {len(paths)} themes, {destination.stat().st_size // 1024} KiB")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--capture-root', type=Path, default=ROOT)
    parser.add_argument('--video', action='store_true', help='Also encode the silent version 3 tour using ffmpeg')
    args = parser.parse_args()
    root = args.capture_root.resolve()
    assets = root / 'assets'
    frames = root / '.test-run.tmp'
    tours = {
        'webssh-demo.gif': [assets / name for name in (
            'workspace-overview.png', 'multi-session.png', 'sftp-workspace.png',
            'commandlibrary.png', 'command-set-builder.png', 'security-center.png',
        )],
        'file-editing.gif': [
            frames / 'file-editing-frames' / '01-dual-pane-overview.png',
            frames / 'file-editing-frames' / '03-readme-preview.png',
            frames / 'file-editing-frames' / '04-content-edited.png',
            assets / 'file-edit-review.png',
            frames / 'file-editing-frames' / '05-saved-preview.png',
            frames / 'file-editing-frames' / '06-transfer-complete.png',
        ],
        'command-sets.gif': sorted((frames / 'command-sets-frames').glob('*.png')),
    }
    for name, sources in tours.items():
        if len(sources) != 6 or any(not source.is_file() for source in sources):
            raise ValueError(f"Missing captures for {name}; run product captures first")
    for name, sources in tours.items():
        encode(sources, assets / name)
        compress(assets / name, 80)
    themes = sorted((frames / 'theme-frames').glob('*.png'))
    if len(themes) != 11:
        raise ValueError('Capture all eleven themes before encoding')
    encode_themes(themes, assets / 'webssh-themes.gif')
    if args.video:
        slides = [assets / name for name in (
            'dashboard.png', 'workspace-overview.png', 'sftp-workspace.png',
            'command-set-builder.png', 'security-center.png',
        )]
        with tempfile.TemporaryDirectory() as temporary:
            sequence = Path(temporary)
            for index, source in enumerate(slides):
                with Image.open(source) as image:
                    image.convert('RGB').resize(SIZE, Image.Resampling.LANCZOS).save(sequence / f'{index:02d}.png')
            subprocess.run([
                'ffmpeg', '-y', '-loglevel', 'error', '-framerate', '1/4',
                '-i', str(sequence / '%02d.png'), '-t', '20', '-r', '24',
                '-c:v', 'libvpx-vp9', '-crf', '34', '-b:v', '0', '-pix_fmt', 'yuv420p',
                str(assets / 'webssh-3-tour.webm'),
            ], check=True)
        print('webssh-3-tour.webm: five slides, 20s, no audio')


if __name__ == '__main__':
    main()
