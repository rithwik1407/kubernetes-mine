#!/usr/bin/env bash
# Deploy the whole lab INTO the K3s cluster: target apps, traffic lab, deception, RBAC and the
# dashboard pod (image built by GitHub Actions, pulled from ghcr.io). No Docker, no venv needed.
#     bash scripts/deploy_cluster.sh            deploy / update
#     bash scripts/deploy_cluster.sh --remove   remove the dashboard pod (lab and data stay)
# Then open http://localhost:8000 (on Windows too: WSL forwards localhost).
set -euo pipefail
cd "$(dirname "$0")/.."
export KUBECONFIG="${KUBECONFIG:-$HOME/.kube/config}"
if [ ! -f "$KUBECONFIG" ] && [ -f /etc/rancher/k3s/k3s.yaml ]; then
    mkdir -p "$(dirname "$KUBECONFIG")"; sudo cp /etc/rancher/k3s/k3s.yaml "$KUBECONFIG"; sudo chown "$USER" "$KUBECONFIG"
fi

if [ "${1:-}" = "--remove" ]; then
    kubectl delete -k deploy/dashboard --ignore-not-found
    echo "Dashboard removed. Lab apps, decoys and the data in /var/lib/kubernetes-mine are kept."
    exit 0
fi

echo "== Cluster"
kubectl get nodes
# the WSL dashboard and the pod would both want port 8000, cni0 capture and the apps' ports
if pgrep -f "uvicorn app:app" >/dev/null; then
    echo "Stopping the dashboard started from this shell (the cluster runs it from now on)"
    pkill -f "uvicorn app:app" || true
fi
pkill -f "live.capture run" 2>/dev/null || true
pkill -f "kubectl port-forward -n target-apps" 2>/dev/null || true

echo "== Lab"
if ! kubectl -n target-apps get deploy 2>/dev/null | grep -qE 'nodered|grafana|influxdb'; then
    kubectl apply -f deploy/target-apps/
fi
kubectl apply -f deploy/namespaces/
kubectl apply -k deploy/traffic-lab
kubectl apply -k deploy/deception
kubectl apply -f deploy/rbac/ids-controller.yaml

echo "== Dashboard"
kubectl apply -k deploy/dashboard
kubectl -n ids-system rollout restart deploy/ids-dashboard >/dev/null   # pull the newest image
if ! kubectl -n ids-system rollout status deploy/ids-dashboard --timeout=420s; then
    echo
    kubectl -n ids-system get pods -o wide
    kubectl -n ids-system describe pod -l app=ids-dashboard | tail -n 15
    echo
    echo "If the event says 'unauthorized' or 'denied' when pulling ghcr.io/...: make the package public once"
    echo "(github.com -> your profile -> Packages -> kubernetes-mine-dashboard -> Package settings -> Change visibility -> Public)"
    exit 1
fi
echo
echo "Dashboard is running in the cluster: http://localhost:8000"
echo "Logs:    kubectl -n ids-system logs deploy/ids-dashboard -f"
echo "Update:  git pull, then run this script again (it pulls the newest image)"
