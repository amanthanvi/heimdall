FROM debian@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends openssh-server openssh-client python3 util-linux \
 && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_* \
 && useradd -m -s /bin/bash lane \
 && useradd -m -s /bin/sh fixture \
 && passwd -d fixture \
 && mkdir -p /run/sshd /opt/m09
RUN --mount=type=bind,source=archive.tar.gz,target=/tmp/c3.tar.gz,readonly echo '925459208009eb4427b969aaf415731a4a94302b067fee91e6d2e83e167836ce  /tmp/c3.tar.gz' | sha256sum --check \
 && tar -xzf /tmp/c3.tar.gz -O heimdall-1.0.0-rc.2-aarch64-unknown-linux-gnu/heimdall > /usr/local/bin/heimdall \
 && echo '2be4262ac0ee035f92610f3591cbff89c8e54a4a7bbb5f002658b8c966f9ab1a  /usr/local/bin/heimdall' | sha256sum --check \
 && chmod 755 /usr/local/bin/heimdall
COPY container/ /opt/m09/
RUN chmod 755 /opt/m09/entry /opt/m09/lane /opt/m09/fixture-login
LABEL org.heimdall.eval.candidate=89ac7ffc23052fd560471ab88340e43fc613a676
ENTRYPOINT ["/opt/m09/entry"]
