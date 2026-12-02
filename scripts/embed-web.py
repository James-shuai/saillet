#!/usr/bin/env python3
"""Replace only generated embedded frontend assets with the verified Vite build."""
from pathlib import Path
import shutil
root = Path(__file__).resolve().parents[1]
source = root / 'web/dist'
target = root / 'internal/webassets/dist'
if not (source / 'index.html').is_file():
    raise SystemExit('Run the frontend build first')
if target.exists():
    shutil.rmtree(target)
shutil.copytree(source, target)
