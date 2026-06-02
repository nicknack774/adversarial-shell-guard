FROM ubuntu:24.04
RUN apt-get update && apt-get install -y bash coreutils grep sed findutils procps sudo && rm -rf /var/lib/apt/lists/*
RUN useradd -m -s /bin/bash testuser
RUN mkdir -p /data /backup /var/log/test /tmp/sandbox
WORKDIR /sandbox
ENTRYPOINT ["/bin/bash"]
