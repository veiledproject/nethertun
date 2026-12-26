# The image of the resolver tests in `cargo xtask linux`: the image of
# xtask/linux with systemd as its first process and systemd-resolved, which
# starts at boot. udev must not replay every device of the machine Docker
# runs on, nor load modules or start a console. systemd-binfmt must not run,
# nor binfmt_misc be mounted: the container shares the kernel's list of
# emulators with every other one, and systemd would clear it.
FROM rust:1.100.1@sha256:d8efef4176c256ac3b3a94cb964ce570e37906df5a818b4e8a0993a886b5932f
RUN apt-get update \
    && apt-get install -y --no-install-recommends systemd systemd-sysv systemd-resolved iproute2 \
    && rm -rf /var/lib/apt/lists/*
RUN systemctl mask systemd-udev-trigger.service systemd-modules-load.service \
        console-getty.service getty@tty1.service \
        systemd-binfmt.service proc-sys-fs-binfmt_misc.automount \
        proc-sys-fs-binfmt_misc.mount
# rust-toolchain.toml asks for this release and its components. Without them,
# rustup tries to download them on the first cargo call.
RUN rustup toolchain install 1.101.0 --profile minimal -c clippy,rustfmt \
    && rustup default 1.101.0
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
