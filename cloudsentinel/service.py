import json
from pathlib import Path
from .processor import events_to_frame
from .detector import ThreatDetector
from .sample_data import make_sample_events

DATA_PATH = Path(__file__).resolve().parent.parent / "data" / "events.json"

def load_events(use_sample: bool = True):
    if use_sample:
        return make_sample_events()
    if not DATA_PATH.exists():
        raise FileNotFoundError(f"Put CloudTrail JSON event list at {DATA_PATH}")
    return json.loads(DATA_PATH.read_text(encoding="utf-8"))

def analyze(use_sample: bool = True):
    events = load_events(use_sample)
    frame = events_to_frame(events)
    result = ThreatDetector().score(frame)
    return result
