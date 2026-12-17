#!/bin/sh
# Start the dashboard inside the cluster. Everything that must survive a restart (database,
# captures, logs, the model retrained on your runs) lives under $STATE, a hostPath on the node.
set -e
STATE="${STATE:-/state}"
APP="${APP_DIR:-/app}"
mkdir -p "$STATE/captures/pcap" "$STATE/captures/flows" "$STATE/logs" "$STATE/models"
for d in captures logs; do
  if [ ! -L "$APP/$d" ]; then rm -rf "${APP:?}/$d"; ln -s "$STATE/$d" "$APP/$d"; fi
done
# the same config with the database and the retrained model moved to $STATE
python - "$STATE" "$APP" <<'PY'
import sys, yaml
state = sys.argv[1]
cfg = yaml.safe_load(open(f"{sys.argv[2]}/config/live.yaml"))
cfg["paths"]["database"] = f"{state}/ids.sqlite"
cfg["paths"]["local_model_dir"] = f"{state}/models/k8s-lab-local"
open(f"{state}/live.yaml", "w").write(yaml.safe_dump(cfg, sort_keys=False))
PY
export IDS_CONFIG="$STATE/live.yaml"
cd "$APP/dashboard"
exec uvicorn app:app --host "${HOST:-127.0.0.1}" --port "${PORT:-8000}" --no-access-log
