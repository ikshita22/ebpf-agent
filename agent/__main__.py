import argparse
import json
import logging
import math
import os
from pathlib import Path
import sqlite3
import sys

from .pipeline import replay
from .profiles import transition
from .storage import Store, encode, status


def main():
    parser = argparse.ArgumentParser(description="eBPF Agent pipeline and trusted profile operations")
    parser.add_argument("--database", default=".local-vm/agent.sqlite3")
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run")
    run.add_argument("--collector", default=".local-vm/build/collector")
    run.add_argument("--queue-capacity", type=int, default=2048)
    run.add_argument("--discovery-seconds", type=float, default=1)
    run.add_argument("--duration", type=float, default=0)
    run.add_argument("--max-events", type=int, default=5000)
    run.add_argument("--max-database-bytes", type=int, default=64 * 1024 * 1024)
    commands.add_parser("status")
    export = commands.add_parser("export")
    export.add_argument("output")
    replay_command = commands.add_parser("replay")
    replay_command.add_argument("recording")
    profile = commands.add_parser("profile")
    profile.add_argument("action", choices=("show", "promote", "rollback", "reset", "reject"))
    profile.add_argument("workload")
    profile.add_argument("--reason", default="")
    profile.add_argument("--actor", default="")
    profile.add_argument("--version", type=int)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    if args.command == "run":
        if not math.isfinite(args.duration) or not 0 <= args.duration <= 86400:
            parser.error("duration must be finite and between 0 and 86400 seconds")
        from .service import run_service
        run_service(args)
    elif args.command == "status":
        print(encode(status(args.database)))
    elif args.command == "replay":
        for record in replay(args.recording):
            print(encode(record))
    elif args.command == "export":
        uri = Path(args.database).resolve().as_uri() + "?mode=ro"
        descriptor = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with sqlite3.connect(uri, uri=True) as db, os.fdopen(descriptor, "w", encoding="utf-8") as output:
            for (body,) in db.execute("SELECT body FROM events ORDER BY n"):
                output.write(body + "\n")
    elif args.command == "profile":
        if args.action == "show":
            uri = Path(args.database).resolve().as_uri() + "?mode=ro"
            with sqlite3.connect(uri, uri=True) as db:
                result = {}
                for table in ("profiles", "versions", "candidates"):
                    cursor = db.execute(f"SELECT * FROM {table} WHERE workload=?", (args.workload,))
                    result[table] = [dict(zip([column[0] for column in cursor.description], row))
                                     for row in cursor.fetchall()]
                print(encode(result))
        else:
            store = Store(args.database)
            try:
                print(encode({"version": transition(store, args.workload, args.action,
                                                   args.actor, args.reason, args.version)}))
            finally:
                store.close()


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, sqlite3.Error) as error:
        logging.error("%s: %s", type(error).__name__, error)
        sys.exit(1)
