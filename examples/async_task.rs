//! Waits on a device and on the routing table as an async task does, with
//! no runtime: `poll_readable` and `Watch::poll_changed` are the crate's
//! side of an async wait, which any executor drives. Here the smallest
//! executor, a waker that wakes the thread and a loop that parks it, runs
//! a task that waits for a change of the routes, then for a packet.
//!
//! Makes an interface, so run it as root, or as an administrator on
//! Windows: `cargo run --example async_task`

use std::future::Future;
use std::net::UdpSocket;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use nethertun::{Config, ErrorKind, Tun, route};

/// Wakes the thread that runs the task.
struct Unpark(std::thread::Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

/// Runs `task` on this thread until it ends.
fn block_on<T>(task: impl Future<Output = T>) -> T {
    let mut task = std::pin::pin!(task);
    let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    loop {
        if let Poll::Ready(done) = task.as_mut().poll(&mut cx) {
            return done;
        }
        std::thread::park();
    }
}

/// Reads the next packet of `tun`, waiting as a task does.
async fn next_packet(tun: &Tun, buf: &mut [u8]) -> nethertun::Result<usize> {
    loop {
        std::future::poll_fn(|cx| tun.poll_readable(cx)).await?;
        match tun.read(buf) {
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            r => return r,
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let watch = route::Watch::new()?;
    let tun = Tun::create(&Config::new("tun0").with_address("10.17.0.1/24".parse()?))?;
    tun.device().set_nonblocking(true)?;
    // A datagram to an address behind the interface, a moment later.
    let socket = UdpSocket::bind("10.17.0.1:0")?;
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(1));
        let _ = socket.send_to(b"hello", "10.17.0.2:5000");
    });
    let n = block_on(async {
        // The new interface changed the routes.
        std::future::poll_fn(|cx| watch.poll_changed(cx)).await?;
        println!("the routes changed");
        let mut packet = vec![0; 65_535];
        next_packet(&tun, &mut packet).await
    })?;
    println!("{} gave the task a packet of {n} bytes", tun.name());
    Ok(())
}
