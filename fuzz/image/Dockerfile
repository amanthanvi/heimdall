FROM debian@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update -qq >/dev/null && apt-get install -y -qq --no-install-recommends ca-certificates curl build-essential lld >/dev/null && rm -rf /var/lib/apt/lists/*
