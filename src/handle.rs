//! What a TUN and a TAP interface share, written once: the methods of
//! [`crate::Tun`] and [`crate::Tap`] that change, read and carry an
//! interface, each documented for the type it is given.

/// Writes the shared methods of `$ty`, whose device carries `$unit`s.
macro_rules! interface_handle {
    ($ty:ident, $unit:literal) => {
        impl $ty {
            /// Changes the interface to `config`, doing only what differs from
            /// the description it holds.
            ///
            /// Changes are made one at a time, beside the reads and writes of
            /// other threads. Where a step fails, what was changed is put
            /// back, so the interface keeps the description it held. Where
            /// putting it back fails too, the error says so, and part of the
            /// change may remain.
            ///
            /// What another program changed of the interface counts as a
            /// difference: an address, route, MTU, MAC, forwarding or setting of
            /// local names of `config` that the system holds no longer is given
            /// again, and so are DNS servers the system lost. Those another
            /// program put in their place stay, and so does `/etc/resolv.conf`
            /// on Linux. To put the interface right
            /// alone, apply the description it holds. The tunnel of an app is
            /// the system's to keep, and is left as the system has it.
            ///
            /// On Linux the routing rules the crate's routes need are put back
            /// too, and stay where the change then fails.
            ///
            /// # A route that changes
            ///
            /// A route that changes in any part, and every route where the
            /// tag changes, is removed before its new form is added. For that
            /// moment its destination takes the next route that matches, such
            /// as the system's default route.
            ///
            /// **To keep a destination inside the interface throughout**, add
            /// the new route beside the old, as one of another preference,
            /// before you drop the old. In an app's tunnel, which holds one route to
            /// a destination, neither may be in reserve. On Windows the two must also differ in
            /// their gateway or interface: Windows keeps one route to a
            /// destination through one interface and gateway, and refuses a
            /// second there with [`crate::ErrorKind::Refused`]. A direct route
            /// added beside one through a gateway still leaves that moment
            /// there, since Windows takes the direct one only while the other is
            /// away. Where neither can differ, the change leaves it too.
            ///
            /// # Errors
            #[doc = concat!(
                "Fails as [`", stringify!($ty), "::create`] does, and leaves the ",
                "interface as it was. It also fails with:"
            )]
            ///
            /// - [`crate::ErrorKind::InvalidInput`] where `config` names another
            ///   interface or, for a TAP interface, asks for the other
            ///   [`crate::TapMode`];
            /// - [`crate::ErrorKind::Stopped`] where the interface was closed, or
            ///   [`crate::Tag::undo`] undoes its tag or that of `config`;
            /// - [`crate::ErrorKind::Refused`] where it names a route the program
            ///   added through the interface with [`crate::route::add`] under
            ///   another tag, or, on Linux, where the calling thread is in
            ///   another network namespace than the one the interface was made
            ///   in.
            pub fn apply(&self, config: &crate::Config) -> crate::Result<()> {
                self.interface.apply(config)
            }

            /// Closes the interface while other threads may still hold it, and
            /// returns once the system has it no longer: its routes and
            /// resolvers are taken back, and its name is free for another.
            ///
            /// Dropping the interface does the same, but cannot say what failed.
            /// Close it where several threads or tasks share it, so that none
            /// has to let go first:
            ///
            /// - **A read or write in progress ends** with
            ///   [`crate::ErrorKind::Stopped`].
            /// - **A wait in progress ends.** It fails with
            ///   [`crate::ErrorKind::Stopped`] itself, or says the device is ready
            ///   and the read after it fails so. An async task that waits is woken
            ///   the same way.
            /// - **Every later call** that reads, writes, changes or asks the
            ///   system fails with [`crate::ErrorKind::Stopped`]. The
            ///   description, name and index it had can still be read.
            /// - **A call after one that succeeded** does nothing.
            ///
            /// In an app's tunnel on iOS, tvOS and visionOS, or in a Network Extension on macOS,
            /// the interface itself is the provider's: this clears its settings
            /// and leaves it to the provider, which can hand it over again.
            ///
            /// # Errors
            ///
            /// The interface is closed to the program all the same, and another
            /// call tries again what is left. Fails:
            ///
            /// - where the system refuses to take back a route or DNS servers, or
            ///   the provider of an app's tunnel to clear its settings;
            /// - with [`crate::ErrorKind::TimedOut`] where the system still has the
            ///   interface 3 s after its device closed, such as on Linux in a
            ///   process that gave up the right to remove it, while another
            ///   process holds the device.
            ///
            /// # Examples
            ///
            /// ```no_run
            #[doc = concat!("use nethertun::{Config, ErrorKind, ", stringify!($ty), "};")]
            ///
            /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
            /// let config = Config::new("nt0").with_address("10.7.0.1/24".parse()?);
            #[doc = concat!("let interface = ", stringify!($ty), "::create(&config)?;")]
            /// std::thread::scope(|s| {
            ///     s.spawn(|| {
            ///         let mut buf = [0; 65_549];
            ///         loop {
            ///             match interface.read(&mut buf) {
            ///                 Ok(n) => println!("{n} bytes"),
            ///                 Err(e) if e.kind() == ErrorKind::Stopped => break,
            ///                 // The device is gone, or failed.
            ///                 Err(e) => break eprintln!("{e}"),
            ///             }
            ///         }
            ///     });
            ///     std::thread::sleep(std::time::Duration::from_secs(60));
            ///     interface.close()
            /// })?;
            /// # Ok(())
            /// # }
            /// ```
            pub fn close(&self) -> crate::Result<()> {
                self.interface.close()
            }

            /// Returns whether the system forwards IPv4 and IPv6 packets between
            /// the interface and others.
            ///
            /// - **On Linux**, IPv4 by the interface's own setting, and IPv6 where
            ///   it is on for all interfaces or, from Linux 6.17, forced on for
            ///   this one.
            /// - **On macOS**, where it is on for the system.
            /// - **On Windows**, where it is on for this interface.
            ///
            /// # Errors
            ///
            /// Fails where the system does not say, and with
            /// [`crate::ErrorKind::Unsupported`] where
            /// [`crate::Capability::ReadForwarding`] is not supported.
            pub fn forwarding(&self) -> crate::Result<crate::Forwarding> {
                self.interface.forwarding()
            }

            /// Keeps `socket` out of the interface: its connections leave by the
            /// network the system would use without it.
            ///
            /// Call it before the socket connects or sends. What it does
            /// depends on the system:
            ///
            /// - **On Linux, macOS and Windows** the crate binds the socket, as
            ///   [`crate::system::bind`] does, to the interface of the system's
            ///   first default route of the socket's version, by
            ///   [`crate::route::defaults`], that leaves by another interface.
            ///   On macOS a default route replaced by one through this
            ///   interface stays scoped to its own, and counts too.
            /// - **On Android** it is `VpnService.protect`.
            /// - **In an Apple packet tunnel**, on macOS too, it does nothing, and
            ///   does not look at the socket: a provider's own connections leave
            ///   outside its tunnel already.
            ///
            /// To use another interface, bind the socket with
            /// [`crate::system::bind`].
            ///
            /// # Errors
            ///
            /// Fails where the system refuses, and with
            /// [`crate::ErrorKind::Refused`]:
            ///
            /// - where the crate binds the socket and no default route of its
            ///   version leaves by another interface;
            /// - on Linux, from a thread in another network namespace, whose
            ///   routes are others.
            pub fn protect(&self, socket: &impl crate::Socket) -> crate::Result<()> {
                self.interface.protect(socket.raw_socket())
            }

            /// Returns whether the system takes IPv4 redirects on the interface
            /// by the kernel's settings: on Linux, one that does not forward IPv4
            /// takes them where its own setting or the one for all interfaces
            /// is on, and one that forwards where both are.
            ///
            /// What the crate keeps from the interface itself, with
            /// [`crate::RouterAdvertisements`], does not count here. Elsewhere
            /// this is `false`.
            ///
            /// # Errors
            ///
            /// Fails where the system does not say.
            pub fn accepts_redirects(&self) -> crate::Result<bool> {
                self.interface.accepts_redirects()
            }

            /// Returns the description the interface holds, as the program
            /// gave it: to change one part, change it and give the result to
            #[doc = concat!("[`", stringify!($ty), "::apply`].")]
            pub fn config(&self) -> crate::Config {
                self.interface.config().given()
            }

            /// Returns the interface's name now: the one asked for, or the one
            /// the system gave where it names the interface itself.
            ///
            /// macOS names a utun itself (`utun` and a number), and a native
            /// TAP interface is a `feth` interface of the crate's; an Android
            /// tunnel established anew for a change is another interface, of
            /// another name and index.
            pub fn name(&self) -> String {
                self.interface.name()
            }

            /// Returns the interface's index now, which the system numbers its
            /// interfaces by.
            pub fn index(&self) -> u32 {
                self.interface.index()
            }

            #[doc = concat!("Returns the device that reads and writes the interface's ", $unit, "s.")]
            pub fn device(&self) -> &crate::Device {
                &self.interface.device
            }

            #[doc = concat!("Reads one ", $unit, ": see [`crate::Device::read`].")]
            ///
            /// # Errors
            ///
            /// As [`crate::Device::read`].
            pub fn read(&self, buf: &mut [u8]) -> crate::Result<usize> {
                self.interface.device.read(buf)
            }

            #[doc = concat!("Writes one ", $unit, ": see [`crate::Device::write`].")]
            ///
            /// # Errors
            ///
            /// As [`crate::Device::write`].
            pub fn write(&self, packet: &[u8]) -> crate::Result<()> {
                self.interface.device.write(packet)
            }

            #[doc = concat!("Waits at most `timeout` for a ", $unit, ": see [`crate::Device::readable`].")]
            ///
            /// # Errors
            ///
            /// As [`crate::Device::readable`].
            pub fn readable(&self, timeout: std::time::Duration) -> crate::Result<bool> {
                self.interface.device.readable(timeout)
            }

            #[doc = concat!("Has an async task wait for a ", $unit, ": see [`crate::Device::poll_readable`].")]
            ///
            /// # Errors
            ///
            /// As [`crate::Device::poll_readable`].
            pub fn poll_readable(
                &self,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<crate::Result<()>> {
                self.interface.device.poll_readable(cx)
            }
        }
    };
}
