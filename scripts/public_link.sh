#!/usr/bin/env bash
# Put the dashboard on the internet with a password, from this machine:
#     bash scripts/public_link.sh              set passwords (first time), open a public https link
#     bash scripts/public_link.sh --password   change the passwords
#     bash scripts/public_link.sh --off        remove the passwords (local use only)
# The link is a Cloudflare quick tunnel (free, no account): it works while this terminal, WSL
# and K3s are running, and changes each time. Press Ctrl+C to take the dashboard offline.
set -euo pipefail
cd "$(dirname "$0")/.."
export KUBECONFIG="${KUBECONFIG:-$HOME/.kube/config}"
NS=ids-system SECRET=ids-dashboard-auth

restart() {
    kubectl apply -k deploy/dashboard >/dev/null
    kubectl -n "$NS" rollout restart deploy/ids-dashboard >/dev/null
    echo "Restarting the dashboard..."
    if ! kubectl -n "$NS" rollout status deploy/ids-dashboard --timeout=420s >/dev/null; then
        echo "The dashboard did not become ready. What Kubernetes says:"
        kubectl -n "$NS" get pods
        kubectl -n "$NS" describe pod -l app=ids-dashboard | tail -n 8
        exit 1
    fi
}

if ! kubectl -n "$NS" get deploy ids-dashboard >/dev/null 2>&1; then
    echo "The dashboard is not deployed in the cluster yet. Run first: bash scripts/deploy_cluster.sh"
    exit 1
fi

if [ "${1:-}" = "--off" ]; then
    kubectl -n "$NS" delete secret "$SECRET" --ignore-not-found >/dev/null
    restart
    echo "Passwords removed: the dashboard is open again on http://localhost:8000 (do not share it now)."
    exit 0
fi

if [ "${1:-}" = "--password" ] || ! kubectl -n "$NS" get secret "$SECRET" >/dev/null 2>&1; then
    echo "Choose the passwords for the public dashboard."
    while true; do
        read -rsp "Admin password (full control, at least 8 characters): " A; echo
        read -rsp "Repeat it: " A2; echo
        if [ "$A" != "$A2" ]; then echo "They don't match, try again."; continue; fi
        if [ ${#A} -lt 8 ]; then echo "Too short, use at least 8 characters."; continue; fi
        break
    done
    read -rsp "Viewer password for reviewers (read only; press Enter to skip): " V; echo
    if [ -n "$V" ] && [ "$V" = "$A" ]; then echo "The viewer password must differ from the admin password."; exit 1; fi
    args=(--from-literal=DASHBOARD_PASSWORD="$A")
    [ -n "$V" ] && args+=(--from-literal=DASHBOARD_VIEW_PASSWORD="$V")
    kubectl -n "$NS" create secret generic "$SECRET" "${args[@]}" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
    unset A A2 V
    restart
    echo "Passwords set. http://localhost:8000 now asks for them too."
fi

if ! command -v cloudflared >/dev/null; then
    echo "Installing cloudflared (Cloudflare's tunnel client)..."
    tmp=$(mktemp -d)
    curl -fsSL -o "$tmp/cloudflared.deb" https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64.deb
    sudo dpkg -i "$tmp/cloudflared.deb" >/dev/null
    rm -rf "$tmp"
fi

echo
echo "Opening the public link... (Ctrl+C takes the dashboard offline again)"
echo "Look for the line with https://....trycloudflare.com below and share that address."
echo
exec cloudflared tunnel --no-autoupdate --url http://localhost:8000
