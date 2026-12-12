FROM docker.io/library/alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc

RUN apk add --no-cache samba-server samba-common-tools samba-client
COPY smb.conf /etc/samba/smb.conf
COPY entrypoint.sh /usr/local/bin/lab-samba
RUN chmod 0755 /usr/local/bin/lab-samba && testparm -s /etc/samba/smb.conf >/dev/null

EXPOSE 445
ENTRYPOINT ["/usr/local/bin/lab-samba"]
