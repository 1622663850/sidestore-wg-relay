FROM alpine:3.24.4

RUN apk add --no-cache python3 nftables iproute2-minimal wireguard-tools-wg
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY LICENSE NOTICE relay.py /app/
COPY loopback/*.py /app/loopback/
# Even --version opens a NETLINK_NETFILTER socket, unsupported by QEMU user mode.
RUN python3 /app/relay.py --help >/dev/null && wg --version && command -v nft && ip -V

HEALTHCHECK --interval=20s --timeout=12s --start-period=20s --retries=3 \
    CMD ["python3", "/app/relay.py", "health"]
ENTRYPOINT ["python3", "/app/relay.py"]
CMD ["run"]
