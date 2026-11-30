# Backing up DefectDojo

`scripts/backup.sh` saves a DefectDojo instance (the one the testcenter syncs
to) and restores it. It adds no service: it talks to the running containers of
the official DefectDojo compose project through `docker exec`.

A backup is a directory `defectdojo-<UTC timestamp>` holding

| File | Content |
|---|---|
| `database.dump` | `pg_dump` in custom format (findings, users, tokens, risk acceptances) |
| `media.tar` | the media directory (uploaded files and evidence) |
| `SHA256SUMS` | checksums, verified before every restore |

## Create

```sh
DD_BACKUP_DIR=/srv/backups/defectdojo sh scripts/backup.sh
```

All names default to those of the official compose project and are
parameters:

| Variable | Default |
|---|---|
| `DD_BACKUP_DIR` | `./defectdojo-backups` |
| `DD_BACKUP_DB_CONTAINER` | `django-defectdojo-postgres-1` |
| `DD_BACKUP_MEDIA_CONTAINER` | `django-defectdojo-uwsgi-1` |
| `DD_BACKUP_MEDIA_PATH` | `/app/media` |
| `DD_BACKUP_DOCKER` | `docker` |

Properties:

- The target directory and every file are readable by the owner only
  (`0700` / `0600`). The dump contains user records and API tokens; keep the
  backups on an encrypted, access-controlled volume.
- No credential is passed on a command line or logged: the database user and
  name come from the environment of the database container, the connection
  uses its local socket.
- A backup is written to `.partial-<timestamp>.XXXXXX` and renamed only when
  complete. After an abort (INT, TERM, HUP) the partial directory is removed;
  after `kill -9` it stays, but never carries a backup name. Restore accepts
  only directories with a matching `SHA256SUMS`.
- The script runs once and exits non-zero on any error. Scheduling (cron,
  systemd timer) is a separate decision and not part of it.

## Restore

```sh
sh scripts/backup.sh restore /srv/backups/defectdojo/defectdojo-20260101T000000Z --yes
```

Restore verifies the checksums, then replaces the whole database (users,
products, API tokens, settings, findings) and the media directory. It always
requires `--yes`, even for an instance that looks empty: a fresh instance
already holds the administrator account created by the initializer. Without
`--yes` it prints what the target holds, exits non-zero and changes nothing.

Recommended procedure on a new host:

1. Start the DefectDojo stack (the initializer creates an empty schema).
2. Stop the web and worker containers (`uwsgi` stays up for the media step;
   stopping `celeryworker` and `celerybeat` avoids writes during the restore).
3. Run the restore.
4. Start everything again; users, tokens and findings are those of the backup.

The backup must be restored into the same DefectDojo version it was taken
from; take a fresh backup before every upgrade.

## Test

`pytest -m e2e tests/e2e/test_backup.py` creates a throwaway instance,
uploads a file, backs up, starts a fresh instance, restores, and compares the
findings and the media files. It also checks the permissions, the abort
behavior, and the refusal without `--yes`.
