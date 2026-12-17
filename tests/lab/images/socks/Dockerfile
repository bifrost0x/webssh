# Dante SOCKS5 in front of the SSH targets. LAB_SOCKS_MODE=open|auth.
FROM docker.io/library/alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e

RUN apk add --no-cache dante-server shadow
COPY sockd-open.conf sockd-auth.conf /etc/
COPY entrypoint.sh /usr/local/bin/lab-socks
RUN chmod 0755 /usr/local/bin/lab-socks

EXPOSE 1080
ENTRYPOINT ["/usr/local/bin/lab-socks"]
