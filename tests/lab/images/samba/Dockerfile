FROM docker.io/library/alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e

RUN apk add --no-cache samba-server samba-common-tools samba-client
COPY smb.conf /etc/samba/smb.conf
COPY entrypoint.sh /usr/local/bin/lab-samba
RUN chmod 0755 /usr/local/bin/lab-samba && testparm -s /etc/samba/smb.conf >/dev/null

EXPOSE 445
ENTRYPOINT ["/usr/local/bin/lab-samba"]
