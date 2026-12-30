"""One bounded desktop-only CPU regression run on the local Ollama service."""
import argparse
import re
from pathlib import Path
import time

import check_desktop_launches
import simulate_desktop as replay

HOST = "http://127.0.0.1:11434"
ROOT = Path(__file__).resolve().parent
CASES = ("desktop_scenarios.jsonl", "desktop_global.jsonl", "desktop_fresh.jsonl",
         "desktop-heldout.jsonl", "desktop_variations.jsonl", "desktop_intermediate.jsonl")


def wait_for_update(previous, seconds):
    """Wait for a new published digest. Model loading and training are external."""
    deadline = time.monotonic() + seconds
    last = None
    while time.monotonic() < deadline:
        try:
            current = replay.digest(HOST)
            if current != previous and current == last:
                return current
            last = current
        except (OSError, KeyError, ValueError, StopIteration):
            last = None
        time.sleep(30)
    raise TimeoutError("No stable update to the desktop tag during the wait window.")


def run(digest):
    if not re.fullmatch("[0-9a-f]{64}",digest):
        raise ValueError("Missing or unexpected model digest")
    target = ROOT / ("desktop-replay-" + digest[:12] + ".jsonl")
    print("CPU verification results",target,flush=True)
    matched = replay.run_suite(HOST, [ROOT / f for f in CASES], target, True, digest)
    bad_launch = check_desktop_launches.run([target])
    return int(bad_launch or not matched)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--after", help="Wait up to four hours for a change from this full tag digest")
    args = parser.parse_args()
    if args.after:
        print("Waiting for a stable publication after",args.after,flush=True)
        model = wait_for_update(args.after, 4*3600)
    else:
        model = replay.digest(HOST)
    raise SystemExit(run(model))
