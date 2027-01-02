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
# Only processes started from a shell: the dashboard pod's own processes are visible here too
# (their cgroup is under kubepods) and must be left to Kubernetes.
shell_pids() { for p in $(pgrep -f "$1"); do grep -q kubepods "/proc/$p/cgroup" 2>/dev/null || echo "$p"; done; }
stop() {
    local pids; pids=$(shell_pids "$1"); [ -n "$pids" ] || return 0
    kill $pids 2>/dev/null || sudo kill $pids 2>/dev/null || true
    sleep 1; pids=$(shell_pids "$1")
    if [ -n "$pids" ]; then echo "WARNING: could not stop $1 (pid $pids)"; fi
    return 0
}
if [ -n "$(shell_pids "uvicorn app:app")" ]; then echo "Stopping the dashboard started from a shell (the cluster runs it from now on)"; fi
stop "uvicorn app:app"
stop "live.capture run"
stop "kubectl port-forward -n target-apps"

# kubectl apply, but when an older copy of the lab has a resource whose fixed fields changed
# ("field is immutable", e.g. a Deployment selector), delete that resource and apply again.
apply_fresh() {
    local out
    if out=$(kubectl apply "$@" 2>&1); then echo "$out"; return 0; fi
    echo "$out" | grep -v ' is invalid' | grep -v 'field is immutable' || true
    if ! echo "$out" | grep -q 'field is immutable'; then echo "$out" >&2; return 1; fi
    echo "$out" | grep -oE 'The [A-Za-z]+ "[^"]+" is invalid' | while read -r _ kind name _; do
        name=${name//\"/}
        ns=$(kubectl get "$kind" -A --field-selector "metadata.name=$name" -o jsonpath='{.items[0].metadata.namespace}' 2>/dev/null || true)
        echo "Replacing old $kind $name${ns:+ in $ns} (it came from an older version of the lab)"
        kubectl delete "$kind" "$name" ${ns:+-n "$ns"} --ignore-not-found --wait=true
    done
    kubectl apply "$@"
}

# Another program (an old backend, on Windows too when WSL shares its ports) on port 8000 keeps
# the dashboard pod from starting: its health check reaches that program and gets 404.
if ! kubectl -n ids-system get pods -l app=ids-dashboard 2>/dev/null | grep -q Running; then
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 http://127.0.0.1:8000/healthz || true)
    if [ -n "$code" ] && [ "$code" != "000" ] && [ "$code" != "200" ]; then
        echo "ERROR: another program is already using port 8000 (it answered $code), so the dashboard can't start."
        echo "Stop it first. On Windows (PowerShell): netstat -ano | findstr :8000   then   Stop-Process -Id <PID> -Force"
        echo "In Ubuntu: sudo ss -ltnp | grep :8000   then   kill <pid>"
        exit 1
    fi
fi

echo "== Lab"
if ! kubectl -n target-apps get deploy 2>/dev/null | grep -qE 'nodered|grafana|influxdb'; then
    kubectl apply -f deploy/target-apps/
fi
apply_fresh -f deploy/namespaces/
apply_fresh -k deploy/traffic-lab
apply_fresh -k deploy/deception
apply_fresh -f deploy/rbac/ids-controller.yaml

echo "== Dashboard"
apply_fresh -k deploy/dashboard
kubectl -n ids-system rollout restart deploy/ids-dashboard >/dev/null   # pull the newest image
if ! kubectl -n ids-system rollout status deploy/ids-dashboard --timeout=420s; then
    echo
    kubectl -n ids-system get pods -o wide
    kubectl -n ids-system describe pod -l app=ids-dashboard | tail -n 15
    echo; kubectl -n ids-system logs deploy/ids-dashboard --tail=15 2>/dev/null || true
    echo
    echo "If the event says 'probe failed ... 404': another program uses port 8000. Stop it and run this again."
    echo
    echo "If the event says 'unauthorized' or 'denied' when pulling ghcr.io/...: make the package public once"
    echo "(github.com -> your profile -> Packages -> kubernetes-mine-dashboard -> Package settings -> Change visibility -> Public)"
    exit 1
fi
echo
echo "Dashboard is running in the cluster: http://localhost:8000"
echo "Logs:    kubectl -n ids-system logs deploy/ids-dashboard -f"
echo "Update:  git pull, then run this script again (it pulls the newest image)"
