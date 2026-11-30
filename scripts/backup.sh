#!/bin/sh
# Backs up and restores a DefectDojo instance: database dump and media files.
#
#   backup.sh [create]            write a new backup below $DD_BACKUP_DIR
#   backup.sh restore DIR --yes   restore the backup in DIR (--yes is required)
#
# The names default to those of the official DefectDojo compose project and
# can be overridden through the environment:
#
#   DD_BACKUP_DIR              target directory            (./defectdojo-backups)
#   DD_BACKUP_DB_CONTAINER     PostgreSQL container        (django-defectdojo-postgres-1)
#   DD_BACKUP_MEDIA_CONTAINER  container with the media    (django-defectdojo-uwsgi-1)
#   DD_BACKUP_MEDIA_PATH       media directory in it       (/app/media)
#   DD_BACKUP_DOCKER           docker command              (docker)
#
# Credentials are never passed on the command line: the database is reached
# through the environment of its own container (local socket, no password).
# A backup is a directory with a database dump, a media archive and a
# checksum file. It is written under a temporary name and renamed when
# complete, so an aborted run never leaves something that looks valid.
# Everything is created readable by the owner only.
set -eu
umask 077

DD_BACKUP_DIR=${DD_BACKUP_DIR:-./defectdojo-backups}
DD_BACKUP_DB_CONTAINER=${DD_BACKUP_DB_CONTAINER:-django-defectdojo-postgres-1}
DD_BACKUP_MEDIA_CONTAINER=${DD_BACKUP_MEDIA_CONTAINER:-django-defectdojo-uwsgi-1}
DD_BACKUP_MEDIA_PATH=${DD_BACKUP_MEDIA_PATH:-/app/media}
DD_BACKUP_DOCKER=${DD_BACKUP_DOCKER:-docker}

DUMP=database.dump
MEDIA=media.tar
SUMS=SHA256SUMS
WORK=

fail() {
    echo "backup.sh: $*" >&2
    exit 1
}

dock() {
    "$DD_BACKUP_DOCKER" "$@"
}

# Runs a PostgreSQL client tool inside the database container; user and
# database come from that container's own environment, so no credential
# appears on any command line.
in_db() {
    # shellcheck disable=SC2016  # expanded by the shell inside the container
    dock exec -i "$DD_BACKUP_DB_CONTAINER" \
        sh -c 'exec "$@" -U "$POSTGRES_USER" -d "$POSTGRES_DB"' sh "$@"
}

cleanup() {
    if [ -n "$WORK" ] && [ -d "$WORK" ]; then
        rm -rf "$WORK"
    fi
}

usage() {
    echo "usage: backup.sh [create] | backup.sh restore DIR --yes" >&2
    exit 2
}

create() {
    mkdir -p "$DD_BACKUP_DIR"
    stamp=$(date -u +%Y%m%dT%H%M%SZ)
    final="$DD_BACKUP_DIR/defectdojo-$stamp"
    [ ! -e "$final" ] || fail "$final already exists"
    WORK=$(mktemp -d "$DD_BACKUP_DIR/.partial-$stamp.XXXXXX")
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM HUP

    in_db pg_dump --format=custom --no-owner >"$WORK/$DUMP"
    dock exec "$DD_BACKUP_MEDIA_CONTAINER" tar -C "$DD_BACKUP_MEDIA_PATH" -cf - . \
        >"$WORK/$MEDIA"
    [ -s "$WORK/$DUMP" ] || fail "the database dump is empty"
    [ -s "$WORK/$MEDIA" ] || fail "the media archive is empty"
    (cd "$WORK" && sha256sum "$DUMP" "$MEDIA" >"$SUMS")

    mv "$WORK" "$final"
    WORK=
    echo "backup written: $final"
}

# Describes what the target holds: findings in the database plus media files.
instance_content() {
    tables=$(in_db psql -At \
        -c "SELECT count(*) FROM pg_tables WHERE tablename = 'dojo_finding'")
    findings=0
    if [ "$tables" != 0 ]; then
        findings=$(in_db psql -At -c "SELECT count(*) FROM dojo_finding")
    fi
    files=$(dock exec "$DD_BACKUP_MEDIA_CONTAINER" find "$DD_BACKUP_MEDIA_PATH" \
        -type f | wc -l)
    echo "$findings findings, $files media files"
}

restore() {
    dir=$1
    confirmed=$2
    [ -d "$dir" ] || fail "no such backup directory: $dir"
    [ -f "$dir/$SUMS" ] || fail "$dir is not a complete backup (no $SUMS)"
    (cd "$dir" && sha256sum -c "$SUMS" >/dev/null) \
        || fail "checksum mismatch, the backup is damaged"

    # Restore replaces the whole instance (users, products, tokens, settings,
    # not only findings), so it never runs without an explicit --yes.
    content=$(instance_content)
    [ "$confirmed" = yes ] \
        || fail "restore overwrites the target instance ($content); repeat with --yes"
    echo "target before restore: $content"

    in_db pg_restore --clean --if-exists --no-owner --single-transaction \
        <"$dir/$DUMP"
    dock exec "$DD_BACKUP_MEDIA_CONTAINER" find "$DD_BACKUP_MEDIA_PATH" \
        -mindepth 1 -delete
    dock exec -i "$DD_BACKUP_MEDIA_CONTAINER" tar -C "$DD_BACKUP_MEDIA_PATH" -xf - \
        <"$dir/$MEDIA"
    echo "restored: $dir"
}

case "${1:-create}" in
create)
    [ $# -le 1 ] || usage
    create
    ;;
restore)
    [ $# -ge 2 ] || usage
    confirmed=no
    if [ $# -eq 3 ] && [ "$3" = --yes ]; then
        confirmed=yes
    elif [ $# -ne 2 ]; then
        usage
    fi
    restore "$2" "$confirmed"
    ;;
*)
    usage
    ;;
esac
