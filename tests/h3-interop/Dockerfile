FROM martenseemann/quic-network-simulator-endpoint@sha256:78d81987a522d543e0781f89c46954a6427588f891b52456f744391ac2b9909b

COPY h3-interop /usr/local/bin/h3-interop
COPY --chmod=755 run_endpoint.sh /run_endpoint.sh

ENTRYPOINT ["/run_endpoint.sh"]
