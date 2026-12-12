# Client tools, secret generator and small stubs for the test lab.
FROM docker.io/library/alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc

RUN apk add --no-cache \
        bind-tools \
        curl \
        iproute2 \
        jq \
        netcat-openbsd \
        openldap-clients \
        openssh-client-default \
        openssh-keygen \
        openssl \
        py3-bcrypt \
        py3-paramiko \
        python3 \
        samba-client \
    && adduser -D -H -u 10001 lab

COPY init/generate.py init/fixture-accounts.json /opt/lab/
COPY github-stub/github_stub.py /opt/lab/github_stub.py
COPY images/tools/ts-node.sh /opt/lab/ts-node.sh
COPY images/tools/toxics.sh /opt/lab/toxics.sh
COPY windows/install.bat.in windows/enable-ssh.ps1.in /opt/lab/windows/
RUN chmod 0755 /opt/lab/*.sh

CMD ["sh"]
