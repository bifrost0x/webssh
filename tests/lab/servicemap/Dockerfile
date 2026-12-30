# One test server: SSH, its own Docker engine and a web server on the host.
FROM docker:29-dind
RUN apk add --no-cache bash curl findutils iproute2 nginx openssh-server openssl \
 && adduser -D -s /bin/bash ops && adduser -D -s /bin/bash gast \
 && addgroup -S docker 2>/dev/null; addgroup ops docker \
 && rm -f /etc/nginx/http.d/default.conf && printf 'PermitRootLogin yes\nPasswordAuthentication yes\nAllowTcpForwarding yes\n' > /etc/ssh/sshd_config
COPY start.sh /usr/local/sbin/lab-start
COPY servers /opt/lab
RUN chmod +x /usr/local/sbin/lab-start
ENTRYPOINT ["/usr/local/sbin/lab-start"]
