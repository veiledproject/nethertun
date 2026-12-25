# The image of `cargo xtask linux`: Rust's newest official image, with the
# release that rust-toolchain.toml names installed in it; iproute2, whose `ip`
# the tests use to look at what the crate made from outside it; and ping, which
# the examples' run sends through the echo example's interface.
FROM rust:1.100.1@sha256:d8efef4176c256ac3b3a94cb964ce570e37906df5a818b4e8a0993a886b5932f
RUN apt-get update \
    && apt-get install -y --no-install-recommends iproute2 iputils-ping \
    && rm -rf /var/lib/apt/lists/*
# rust-toolchain.toml asks for this release and its components. Without them,
# rustup tries to download them on the first cargo call.
RUN rustup toolchain install 1.101.0 --profile minimal -c clippy,rustfmt \
    && rustup default 1.101.0
