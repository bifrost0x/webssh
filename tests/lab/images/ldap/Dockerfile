# OpenLDAP with StartTLS from the per-run lab CA. LAB_LDAP_NAME=ldap1|ldap2.
FROM docker.io/library/alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e

RUN apk add --no-cache openldap openldap-back-mdb openldap-clients
COPY slapd.conf.in /etc/openldap/lab-slapd.conf.in
COPY entrypoint.sh /usr/local/bin/lab-slapd
RUN chmod 0755 /usr/local/bin/lab-slapd

EXPOSE 389 636
ENTRYPOINT ["/usr/local/bin/lab-slapd"]
