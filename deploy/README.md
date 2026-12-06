# Deployment

The dev server runs KubuniProxy as a native binary under systemd (see
[ADR 0006](../docs/decisions/0006-native-systemd-deploy.md)). The systemd unit
and `deploy/dev/deploy.sh` arrive with Phase 0 step 8. Docker, Compose and .deb
packaging are Phase 2.
