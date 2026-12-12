# Dante SOCKS5 in front of the SSH targets. LAB_SOCKS_MODE=open|auth.
FROM docker.io/library/alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc

RUN apk add --no-cache dante-server shadow
COPY sockd-open.conf sockd-auth.conf /etc/
COPY entrypoint.sh /usr/local/bin/lab-socks
RUN chmod 0755 /usr/local/bin/lab-socks

EXPOSE 1080
ENTRYPOINT ["/usr/local/bin/lab-socks"]
