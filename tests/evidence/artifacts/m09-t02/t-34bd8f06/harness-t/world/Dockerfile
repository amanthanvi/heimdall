FROM debian@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends openssh-server openssh-client python3 util-linux \
 && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_* \
 && useradd -m -s /bin/bash lane \
 && useradd -m -s /bin/sh fixture \
 && passwd -d fixture \
 && mkdir -p /run/sshd /opt/m09
RUN --mount=type=bind,source=archive.tar.gz,target=/tmp/c3.tar.gz,readonly echo 'ce463b1530fab8e70dc91a965cfd590824571cadc96e76f81f96058345249219  /tmp/c3.tar.gz' | sha256sum --check \
 && tar -xzf /tmp/c3.tar.gz -O heimdall-1.0.0-rc.1-aarch64-unknown-linux-gnu/heimdall > /usr/local/bin/heimdall \
 && echo '30b79d7fc66653b5e3074efc9b0839f3456eeee23980132f78c422c30fd56873  /usr/local/bin/heimdall' | sha256sum --check \
 && chmod 755 /usr/local/bin/heimdall
COPY container/ /opt/m09/
RUN chmod 755 /opt/m09/entry /opt/m09/lane /opt/m09/fixture-login
LABEL org.heimdall.eval.candidate=34bd8f061f64fccc4d158eafaee02a196c829e66
ENTRYPOINT ["/opt/m09/entry"]
