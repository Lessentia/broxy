//! Linux AF_UNIX signals a full listen queue with EAGAIN. No connection is
//! pending in that case, so waiting for writability would not wait for space.
use super::{Duration, Instant, Path, ProxyError, UnixStream, remaining_until};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;

pub(super) fn connect(socket: &Path, deadline: Instant) -> Result<UnixStream, ProxyError> {
    let mut addr = libc::sockaddr_un {
        sun_family: libc::sa_family_t::try_from(libc::AF_UNIX)
            .map_err(|_| ProxyError::Io("invalid Unix address family".into()))?,
        sun_path: [0; 108],
    };
    let bytes = socket.as_os_str().as_bytes();
    if bytes.is_empty() || bytes.contains(&0) || bytes.len() >= addr.sun_path.len() {
        return Err(ProxyError::Io("invalid visual socket path".into()));
    }
    for (dest, byte) in addr.sun_path.iter_mut().zip(bytes) {
        *dest = libc::c_char::from_ne_bytes([*byte]);
    }
    loop {
        remaining_until(deadline, "visual")?;
        match try_connect(&addr) {
            Ok(stream) => {
                stream
                    .set_nonblocking(false)
                    .map_err(|e| ProxyError::Io(e.to_string()))?;
                return Ok(stream);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let remaining = remaining_until(deadline, "visual")?;
                std::thread::sleep(remaining.min(Duration::from_millis(5)));
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(ProxyError::Io(format!("visual socket connect: {e}"))),
        }
    }
}

#[expect(
    unsafe_code,
    reason = "std UnixStream has no nonblocking constructor for a pathname connect"
)]
fn try_connect(addr: &libc::sockaddr_un) -> io::Result<UnixStream> {
    let flags = libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
    let len = libc::socklen_t::try_from(std::mem::size_of_val(addr))
        .map_err(|_| io::ErrorKind::InvalidInput)?;
    // SAFETY: socket takes only integer constants and returns a fresh descriptor on success.
    let fd = unsafe { libc::socket(libc::AF_UNIX, flags, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: this is the only owner of the newly created Unix stream socket.
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    // SAFETY: the stream remains live and addr points to an initialized sockaddr_un of len bytes.
    if unsafe { libc::connect(stream.as_raw_fd(), std::ptr::from_ref(addr).cast(), len) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(stream)
}
