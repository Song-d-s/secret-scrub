"""Put python/ on sys.path so tests can import secret_scrub without installing."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
