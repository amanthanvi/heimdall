FROM debian@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends openssh-server openssh-client python3 util-linux \
 && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_* \
 && useradd -m -s /bin/bash lane \
 && useradd -m -s /bin/sh fixture \
 && passwd -d fixture \
 && mkdir -p /run/sshd /opt/m09
RUN --mount=type=bind,source=archive.tar.gz,target=/tmp/c3.tar.gz,readonly echo 'dc81f041d0e6cda5edec97e92f086e773594b67e9bab152cc776580ddc5da26d  /tmp/c3.tar.gz' | sha256sum --check \
 && tar -xzf /tmp/c3.tar.gz -O heimdall-1.0.0-rc.1-aarch64-unknown-linux-gnu/heimdall > /usr/local/bin/heimdall \
 && echo 'd23abc93d72261c45571856debad200affa39274de46504dc7002b96a55c6f4b  /usr/local/bin/heimdall' | sha256sum --check \
 && chmod 755 /usr/local/bin/heimdall
COPY container/ /opt/m09/
RUN chmod 755 /opt/m09/entry /opt/m09/lane /opt/m09/fixture-login
LABEL org.heimdall.eval.candidate=e2349a2ca7c8e5d3ed42caeb8a1b5a49048bef39
ENTRYPOINT ["/opt/m09/entry"]
