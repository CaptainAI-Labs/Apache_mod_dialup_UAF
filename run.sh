#!/usr/bin/env bash
# Start the vulnerable httpd lab and export the client certificate.
#
# The exploit client is NOT run here.  After this script returns, run:
#     python3 poc.py --target 127.0.0.1:8443
# The PoC triggers the UAF and then relays an interactive shell from the
# bind shell (127.0.0.1:4444) started by the payload.
#
#     ./run.sh stop     # stop / reset the container
set -uo pipefail
cd "$(dirname "$0")"

IMAGE="${IMAGE:-httpd-dialup-rce}"
NAME="${NAME:-httpd-dialup-rce}"

if [ "${1:-}" = "stop" ]; then
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    echo "[+] stopped $NAME"
    exit 0
fi

mkdir -p client-certs
chmod 700 client-certs

echo "[*] building $IMAGE"
docker build -t "$IMAGE" . || exit 1

docker rm -f "$NAME" >/dev/null 2>&1 || true
echo "[*] starting httpd (setarch -R, MALLOC_ARENA_MAX=1)"
echo "[*] publishing 127.0.0.1:8443 (https/h2) and 127.0.0.1:4444 (bind shell)"
docker run -d --name "$NAME" \
    --security-opt seccomp=unconfined \
    -e MALLOC_ARENA_MAX=1 \
    -p 127.0.0.1:8443:8443 \
    -p 127.0.0.1:4444:4444 \
    "$IMAGE" >/dev/null || { echo "[-] docker run failed"; exit 1; }

ok=0
for _ in $(seq 1 100); do
    if docker exec "$NAME" grep -q "h2_workers: created" \
        /opt/httpd-nommap/logs/error_log 2>/dev/null; then
        ok=1; break
    fi
    sleep 0.2
done
if [ "$ok" != 1 ]; then
    echo "[-] server did not start"
    docker logs "$NAME" 2>&1 | tail -50 || true
    exit 1
fi

# The RCE client certificate (payload extension) lives in the image; export it
# so the PoC can run on the host.
docker cp "$NAME":/opt/poc/certs/c4.crt client-certs/c4.crt || exit 1
docker cp "$NAME":/opt/poc/certs/c4.key client-certs/c4.key || exit 1
chmod 600 client-certs/c4.key

PY=""
for cand in python3 /usr/bin/python3 python; do
    if command -v "$cand" >/dev/null 2>&1 && \
       "$cand" -c 'import h2' >/dev/null 2>&1; then
        PY="$cand"
        break
    fi
done
if [ -z "$PY" ]; then
    echo "[!] no Python with the h2 module found."
    echo "    Install it in the active environment: python3 -m pip install h2"
    PY=python3
elif [ "$PY" != "python3" ]; then
    echo "[*] active python3 lacks h2; using $PY"
fi

cat <<EOF

[+] vulnerable httpd is running: https://127.0.0.1:8443 (ALPN h2)
[+] client cert exported:        client-certs/c4.crt
[+] get an interactive shell:    $PY poc.py --target 127.0.0.1:8443
[+] stop / reset the lab:        ./run.sh stop

EOF
