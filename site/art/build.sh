#!/usr/bin/env bash
# Makes every picture in site/public/img. Needs Blender, uv and ffmpeg.
# WORK keeps the large PNG files, so finished renders are not repeated.
set -euo pipefail
cd "$(dirname "$0")/.."
work=${WORK:-$(mktemp -d)}
mkdir -p "$work/loop" public/img
render() { blender -b --factory-startup -P art/render.py -- "$@" > "$work/blender.log" 2>&1; }
finish() { uv run -q --no-project --with pillow --with numpy python art/finish.py "$@"; }

for scene in parcel keys jar trail; do
  [ -f "$work/$scene.png" ] || render "$scene" "$work/$scene.png" 1 200
  echo "$scene rendered $(date +%T)"
done
finish public/img/parcel.webp "$work/parcel.png"
finish public/img/keys.webp "$work/keys.png"
finish public/img/jar.webp "$work/jar.png"
finish public/img/trail.webp "$work/trail.png" --fade 0.3
ffmpeg -y -loglevel error -i "$work/parcel.png" -filter_complex "color=0xDCE8F0:1200x630:d=1[b];[0]crop=1440:756:30:180,scale=1200:630[a];[b][a]overlay" -frames:v 1 public/img/share.png
ffmpeg -y -loglevel error -i "$work/parcel.png" -vf "crop=330:330:760:310,scale=128:128" -frames:v 1 public/img/icon.png
echo "stills done $(date +%T)"

[ -f "$work/loop/35.png" ] || render parcel "$work/loop/%02d.png" 0.7 72 36
finish public/img/parcel-loop.webp "$work"/loop/*.png --width 900 --quality 62 --moving 0.38 0.1 0.86 0.52
echo "loop done $(date +%T)"
ls -l public/img
