# Deploying bunker

Pick one way to schedule each database. If two overlap, the later run exits 4 (lock held).

| Where | Use |
|---|---|
| One Linux host, schedules in `config.yaml` | `systemd/bunker.service` (`bunker daemon`) |
| One Linux host, one systemd timer per database | `systemd/bunker-backup@.service` + `.timer` |
| Kubernetes | `kubernetes/cronjob.yaml` |

## systemd

`make build`, then as root:

```bash
useradd --system --home-dir /var/lib/bunker --shell /usr/sbin/nologin bunker
install -m 0755 bin/bunker /usr/local/bin/bunker
install -d -m 0750 -g bunker /etc/bunker
install -m 0640 -g bunker config.example.yaml /etc/bunker/config.yaml        # then edit it
install -m 0640 -g bunker deploy/systemd/bunker.env.example /etc/bunker/bunker.env   # then fill in the secrets
cp deploy/systemd/bunker.service deploy/systemd/bunker-backup@.* /etc/systemd/system/
systemctl daemon-reload

systemctl enable --now bunker                      # daemon, or:
systemctl enable --now bunker-backup@orders.timer  # one database per timer
```

- Set `lock_dir: /var/lib/bunker/locks`, so manual runs as `bunker` share the services' locks.
- With `storages.*.type: local`, uncomment `ReadWritePaths=` in the unit and point it at the backup folder.
- The `docker-*` executors need `SupplementaryGroups=docker`, which is root-equivalent on the host.
- Check the setup with `sudo -u bunker bunker doctor --config /etc/bunker/config.yaml`
  (export the variables from `bunker.env` first). Logs: `journalctl -u bunker`.

## Container image

`make docker` builds `bunker:<version>`: bunker plus PostgreSQL client tools 14-17 (and, on amd64, the MySQL 8.4 and MongoDB tools; not MariaDB's), running as UID 10001.
Use it with `executor.type: local`.

```bash
docker run --rm --read-only --tmpfs /tmp --cap-drop ALL \
  -v "$PWD/config.yaml:/etc/bunker/config.yaml:ro" -v /srv/backups:/backups \
  -e ORDERS_DB_PASSWORD \
  bunker:dev backup --config /etc/bunker/config.yaml --db orders
```

- With `--read-only`, set `lock_dir: /tmp/locks` in the config.
- A local backup folder must be writable by UID 10001.
- To run `daemon` in a container, stop it with a long enough timeout: `docker stop -t 300`.

## Kubernetes

Push the image to your registry, set `image:` in `cronjob.yaml`, then follow the comments at the top of that file.
