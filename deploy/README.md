# Linux service example

The included systemd unit runs the Python loopback preview. Use it on a Linux machine where you intend to run that preview as a service. For day-to-day development, you can start the server directly as shown in the repository README.

Place the source checkout at `/opt/spirit-stones-offline-server` or edit `WorkingDirectory` in the unit. Check that the service can read the checkout and that its Python interpreter meets the server requirements. systemd gives the service a dedicated identity and keeps its generated state in `/var/lib/spirit-stones-offline-server`.

```sh
sudo install -m 0644 deploy/spirit-stones-preview.service /etc/systemd/system/spirit-stones-preview.service
sudo systemctl daemon-reload
sudo systemctl start spirit-stones-preview.service
systemctl status spirit-stones-preview.service
journalctl -u spirit-stones-preview.service
```

The preview listens at `http://127.0.0.1:8443/`. The synthetic data can make the readiness endpoint report HTTP 503 even when the process is serving requests. Keep the preview on loopback. Its defaults are for local development and testing.

To stop it, run `sudo systemctl stop spirit-stones-preview.service`. State persists across restarts. Back up that directory locally if you need to retain your development progress and keep it outside Git.
