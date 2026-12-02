#!/usr/bin/env python3
"""Fail closed until full integration and acceptance evidence is committed."""
import json
from pathlib import Path
root=Path(__file__).resolve().parents[1]
status=json.loads((root/'deploy/release-status.json').read_text())
pending=[key for key,value in status.items() if value is not True]
if pending:
    raise SystemExit('Full release blocked: '+', '.join(pending))
print('Full release gates passed')
