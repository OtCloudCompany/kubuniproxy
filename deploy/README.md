# Deployment

The dev server runs KubuniProxy as a native binary under systemd (see
[ADR 0006](../docs/decisions/0006-native-systemd-deploy.md)). Docker, Compose
and .deb packaging are Phase 2.

## Dev/test server (kubuniproxy.otcloud.co.ke)

| What | Where |
| --- | --- |
| Source checkout | `~/kubuniproxy` (the deploying user) |
| Binary | `/opt/kubuniproxy/kubuniproxy` |
| Config | `/etc/kubuniproxy/config.yaml` (from `deploy/dev/config.yaml` on first deploy, then edited on the server) |
| Publisher list | `/etc/kubuniproxy/resources.yaml`, replaced from `deploy/resources.yaml` on every deploy |
| Database | `/var/lib/kubuniproxy/kubuniproxy.db` |
| Service | `kubuniproxy.service` (`deploy/dev/kubuniproxy.service`), user `kubuniproxy` |
| Logs | `journalctl -u kubuniproxy` |

DNS needs an A record for `kubuniproxy.otcloud.co.ke` and a wildcard
`*.kubuniproxy.otcloud.co.ke` pointing at the server. Ports 80 (and 443 once
TLS is set up) must be open.

### First deploy

    sudo snap install go --classic
    git clone https://github.com/OtCloudCompany/kubuniproxy.git ~/kubuniproxy
    ~/kubuniproxy/deploy/dev/deploy.sh

Then create an admin account (it asks for the password):

    sudo -u kubuniproxy /opt/kubuniproxy/kubuniproxy user -config /etc/kubuniproxy/config.yaml add -role super_admin <name>

### Every later deploy

After a pull request is merged:

    ~/kubuniproxy/deploy/dev/deploy.sh

It pulls, builds, installs the binary, unit and publisher list, checks the config, applies
migrations, restarts the service and waits for `/healthz`.

### HTTPS

Until the wildcard certificate is in place (ADR 0007) the server listens on
plain HTTP, so use test accounts only. With a certificate for
`kubuniproxy.otcloud.co.ke` and `*.kubuniproxy.otcloud.co.ke`, set in
`/etc/kubuniproxy/config.yaml`:

    listen:
      http: ":80"
      https: ":443"
    tls:
      cert_file: /etc/kubuniproxy/tls/fullchain.pem
      key_file: /etc/kubuniproxy/tls/privkey.pem

and restart with `sudo systemctl restart kubuniproxy`. The certificate is read
at start, so restart after each renewal.
