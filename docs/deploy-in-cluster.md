# Running the dashboard inside the K3s cluster

The dashboard, packet capture, CICFlowMeter, the ML model and the deception controller run
as one pod (`ids-system/ids-dashboard`). Nothing has to be installed on the machine except
K3s and `kubectl`.

## Deploy

```bash
cd ~/kubernetes-mine
git pull origin claude/project-thread-4cqcq5
bash scripts/deploy_cluster.sh
```

Open http://localhost:8000. This works from Windows too, because WSL forwards localhost.
The target apps are at http://localhost:1880, http://localhost:3000/login and
http://localhost:8086.

The script:

1. stops a dashboard started earlier with `run_dashboard.sh`, because the pod needs the same
   ports and capture interface,
2. applies the lab (target apps if missing, traffic lab, deception, RBAC),
3. deploys `deploy/dashboard` and waits until the pod is ready.

Run it again after every `git pull`: it pulls the newest image.

## First time only: make the image public

GitHub Actions (`.github/workflows/dashboard-image.yml`) builds the image on every push and
stores it at `ghcr.io/rithwik1407/kubernetes-mine-dashboard`. New packages on GitHub start
private, so K3s can't pull it until you change that once:
github.com → your profile → **Packages** → `kubernetes-mine-dashboard` →
**Package settings** → **Change visibility** → **Public**.

## How it works

| What | How |
|---|---|
| Capture | `hostNetwork: true` and the `NET_RAW`/`NET_ADMIN` capabilities let tcpdump read the pod bridge `cni0`, as in WSL |
| Cluster access | service account `ids-dashboard`: the same least-privilege roles as `ids-controller`, plus an operator role limited to `target-apps`, `ids-traffic` and `ids-deception` (update the generator, start the apps, port-forwards) |
| Data | `/var/lib/kubernetes-mine` on the node: database, captures, logs and the model retrained on your runs. It survives restarts and updates |
| Address | binds `127.0.0.1:8000` on the node. To reach it from other machines, set `HOST` to `0.0.0.0` in `deploy/dashboard/dashboard.yaml` |

## Useful commands

```bash
kubectl -n ids-system get pods -o wide             # is it running?
kubectl -n ids-system logs deploy/ids-dashboard -f # live log
bash scripts/deploy_cluster.sh --remove            # stop it (lab and data stay)
```

To go back to the WSL way, run `bash scripts/deploy_cluster.sh --remove`, then
`bash scripts/run_dashboard.sh`.
