"""Background jobs: the digests at the configured hours, and nightly removal of old quarantine items and log rows."""
from __future__ import annotations

import sys
import time
import traceback

from . import config, digest
from .store import Store


MAX_TRIES = 30      # once a minute; people still missed then get the same items in the next digest


def slot_tries(value: str | None) -> int:
    """How often a digest slot was tried; MAX_TRIES once it is done. "running" is a try that an older version left unfinished."""
    if not value:
        return 0
    if value == "running":
        return 1
    return int(value.split()[1]) if value.startswith("try ") else MAX_TRIES


def tick(cfg, store: Store, secret: bytes, now: float) -> None:
    local = time.localtime(now)
    today = time.strftime("%Y-%m-%d", local)
    for hour in sorted(cfg.digest.hours):
        key = f"digest_slot:{today}:{hour:02d}"
        tries = slot_tries(store.state_get(key)) if local.tm_hour >= hour else MAX_TRIES
        if tries < MAX_TRIES:
            store.state_set(key, f"try {tries + 1}")     # written first: if the database is read-only, nothing is sent every minute
            start = time.mktime((local.tm_year, local.tm_mon, local.tm_mday, hour, 0, 0, 0, 0, -1))
            sent, failed = digest.run(cfg, store, secret, now, unless_since=start)
            if not failed:
                store.state_set(key, f"sent {sent}")
            if sent or failed or not tries:
                done = digest.summary(sent, failed)
                store.state_set("digest_run", f"{time.strftime('%Y-%m-%d %H:%M', local)}: {done}")
                print(f"tidegate scheduler: digest slot {today} {hour:02d}:00: {done}", flush=True)
    if store.state_get("cleanup_day") != today and local.tm_hour >= 3:
        held, logs = store.cleanup(cfg.retention.quarantine_days, cfg.retention.log_days, now)
        store.state_set("cleanup_day", today)
        print(f"tidegate scheduler: cleanup removed {held} quarantine item(s) and {logs} log row(s)", flush=True)


def main() -> None:
    cfg = config.load()
    secret = config.secret_key()
    store = Store(cfg.paths.data)
    print("tidegate scheduler: started", flush=True)
    while True:
        try:
            tick(cfg, store, secret, time.time())
        except Exception:
            traceback.print_exc(file=sys.stderr)
        time.sleep(60)


if __name__ == "__main__":
    main()
