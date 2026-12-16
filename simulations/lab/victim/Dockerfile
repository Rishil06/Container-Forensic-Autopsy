FROM alpine:3.20
RUN apk add --no-cache curl bash netcat-openbsd sudo busybox-extras
RUN mkdir -p /srv/secrets && echo "SYNTHETIC-DB-PASSWORD=not-a-real-secret" > /srv/secrets/db_password.txt \
    && chmod 600 /srv/secrets/db_password.txt
