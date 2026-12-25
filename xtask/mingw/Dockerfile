# The image of `cargo xtask mingw`: Rust's newest official image, with the
# release that rust-toolchain.toml names installed in it, and MinGW-w64, which
# links the crate's tests for Windows, so that every function the crate takes
# from the system's libraries is found.
FROM rust:1.100.1@sha256:d8efef4176c256ac3b3a94cb964ce570e37906df5a818b4e8a0993a886b5932f
RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc-mingw-w64-x86-64 \
    && rm -rf /var/lib/apt/lists/*
RUN rustup toolchain install 1.101.0 --profile minimal -c clippy,rustfmt \
        -t x86_64-pc-windows-gnu \
    && rustup default 1.101.0
