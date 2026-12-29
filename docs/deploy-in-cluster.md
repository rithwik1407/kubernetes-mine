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

You only run this once. After that the dashboard updates itself: every push to GitHub
builds a new image, and the pod checks for it every 10 minutes and installs it when no attack
run is in progress. You can also do it by hand on the **System** page (**Update now**), or
turn the automatic updates off there. New versions of the traffic generator and the decoy
server are applied by the new pod when it starts.

Run the script again only if `deploy/dashboard/dashboard.yaml` itself changed (new
permissions, for example); the update notes will say so.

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

## Public link (internet)

```bash
bash scripts/public_link.sh
```

The first time, it asks for an **admin password** (full control) and an optional **viewer
password** (read only, for reviewers). These are stored in the Secret
`ids-system/ids-dashboard-auth`, never in the code. It then opens a Cloudflare tunnel and
prints a public `https://….trycloudflare.com` address.

- The link works while that terminal, WSL and K3s are running, and it changes each time.
  Press Ctrl+C to take the dashboard offline.
- With a password set, http://localhost:8000 asks for it too. Viewers can see every page but
  get "read-only access" for anything that changes the lab.
- `bash scripts/public_link.sh --password` changes the passwords.
  `bash scripts/public_link.sh --off` removes them; only do that when no tunnel is running.
- For a link that never changes and stays up when the laptop is off, run the same setup on a
  cloud server (x86, 2 vCPU, 4 GB RAM, Ubuntu 24.04), or use a named Cloudflare tunnel with
  your own domain.
