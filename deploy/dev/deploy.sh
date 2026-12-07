#!/usr/bin/env bash
# Deploy KubuniProxy on the dev/test server from this git checkout.
#
#   cd ~/kubuniproxy && deploy/dev/deploy.sh
#
# Run as a user with sudo. It pulls the current branch, builds, and installs
# the binary, the systemd unit and (first time only) the config, then
# applies database migrations and restarts the service. Safe to re-run.
set -euo pipefail

cd "$(dirname "$0")/../.."
SRC=$(pwd)
BIN_DIR=/opt/kubuniproxy
CONF_DIR=/etc/kubuniproxy
CONF=$CONF_DIR/config.yaml
UNIT=/etc/systemd/system/kubuniproxy.service
export GOTOOLCHAIN=auto

step() { printf '\n==> %s\n' "$*"; }

command -v go >/dev/null || { echo "Go is not installed. Run: sudo snap install go --classic" >&2; exit 1; }

# Pull first, then run the freshly pulled copy of this script, so a change
# to deploy.sh takes effect in the same deploy.
if [ -z "${KPX_REEXEC:-}" ]; then
	step "Updating source in $SRC"
	git pull --ff-only
	KPX_REEXEC=1 exec "$SRC/deploy/dev/deploy.sh" "$@"
fi
git log --oneline -1

step "Building"
make build
./bin/kubuniproxy version

step "Installing"
if ! id kubuniproxy >/dev/null 2>&1; then
	sudo useradd --system --home-dir /var/lib/kubuniproxy --no-create-home --shell /usr/sbin/nologin kubuniproxy
fi
sudo install -d -m 0755 "$BIN_DIR"
sudo install -d -m 0750 -o root -g kubuniproxy "$CONF_DIR"
sudo install -d -m 0750 -o kubuniproxy -g kubuniproxy /var/lib/kubuniproxy
sudo install -m 0755 bin/kubuniproxy "$BIN_DIR/kubuniproxy.new"
sudo mv -f "$BIN_DIR/kubuniproxy.new" "$BIN_DIR/kubuniproxy"
# /etc/kubuniproxy is not readable by the deploying user, so test with sudo.
if ! sudo test -f "$CONF"; then
	sudo install -m 0640 -o root -g kubuniproxy deploy/dev/config.yaml "$CONF"
	echo "Installed $CONF (first deploy). Later edits happen there, not in git."
fi
# The publisher list comes from git and is replaced on every deploy;
# config.yaml (host, TLS, listen addresses) is never touched after the first.
sudo install -m 0640 -o root -g kubuniproxy deploy/resources.yaml "$CONF_DIR/resources.yaml"
if ! sudo cmp -s deploy/dev/kubuniproxy.service "$UNIT"; then
	sudo install -m 0644 deploy/dev/kubuniproxy.service "$UNIT"
	sudo systemctl daemon-reload
fi

step "Checking config and migrating the database"
CHECK=$(sudo -u kubuniproxy "$BIN_DIR/kubuniproxy" check-config -config "$CONF")
echo "$CHECK"
PROXY_HOST=$(printf '%s\n' "$CHECK" | sed -n 's/.*(proxy host \([^,]*\),.*/\1/p')
sudo -u kubuniproxy "$BIN_DIR/kubuniproxy" migrate -config "$CONF" up

step "Restarting"
sudo systemctl enable --quiet kubuniproxy
sudo systemctl restart kubuniproxy
for _ in $(seq 1 20); do
	# With HTTPS on, port 80 only redirects, so try HTTPS on the proxy host
	# first (certificate not checked: this is a liveness check), then HTTP.
	if curl -fsSk --resolve "$PROXY_HOST:443:127.0.0.1" "https://$PROXY_HOST/healthz" >/dev/null 2>&1 ||
		curl -fsS http://127.0.0.1/healthz >/dev/null 2>&1; then
		echo "kubuniproxy is up: $(systemctl show -p ActiveState --value kubuniproxy)"
		exit 0
	fi
	sleep 0.5
done
echo "kubuniproxy did not answer /healthz. Recent log:" >&2
sudo journalctl -u kubuniproxy -n 30 --no-pager >&2
exit 1
