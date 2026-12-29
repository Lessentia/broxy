use super::*;

fn http_chunk(bytes: &[u8]) -> Vec<u8> {
    let mut out = format!("{:x}\r\n", bytes.len()).into_bytes();
    out.extend_from_slice(bytes);
    out.extend_from_slice(b"\r\n");
    out
}

fn write_micro_fragmented(
    sock: &mut std::net::TcpStream,
    bytes: &[u8],
    sizes: &[usize],
) -> std::io::Result<()> {
    use std::io::Write;
    let mut rest = bytes;
    for &size in sizes.iter().cycle() {
        if rest.is_empty() {
            break;
        }
        let take = rest.len().min(size.max(1));
        let (head, tail) = rest.split_at(take);
        sock.write_all(head)?;
        sock.flush()?;
        rest = tail;
    }
    Ok(())
}

fn drain_http_request(sock: &mut std::net::TcpStream) -> std::io::Result<String> {
    use std::io::Read;
    let mut raw = Vec::new();
    let mut buf = [0u8; 512];
    loop {
        let n = sock.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if let Some(slice) = buf.get(..n) {
            raw.extend_from_slice(slice);
        }
        if raw.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&raw).into_owned())
}

struct ChunkedSseReader {
    head: Option<String>,
    raw_head: Vec<u8>,
    decoder: broxy_proxy::ChunkedDecoder,
    decoded: String,
    complete: bool,
}

impl ChunkedSseReader {
    fn new() -> Self {
        Self {
            head: None,
            raw_head: Vec::new(),
            decoder: broxy_proxy::ChunkedDecoder::new(1024 * 1024),
            decoded: String::new(),
            complete: false,
        }
    }

    fn read_until(
        &mut self,
        sock: &mut std::net::TcpStream,
        read_sizes: &[usize],
        pause: std::time::Duration,
        mut stop_when: impl FnMut(&str) -> bool,
    ) -> Result<(), Box<dyn std::error::Error>> {
        use std::io::Read;
        let mut buf = [0u8; 7];
        for &size in read_sizes.iter().cycle() {
            if self.complete || stop_when(&self.decoded) {
                return Ok(());
            }
            let cap = size.clamp(1, buf.len());
            let target = buf.get_mut(..cap).ok_or("invalid read slice")?;
            let n = sock.read(target)?;
            if n == 0 {
                if self.head.is_some() && !self.complete {
                    assert!(
                        self.decoder.finish().is_err(),
                        "premature EOF unexpectedly passed ChunkedDecoder::finish"
                    );
                }
                return Ok(());
            }
            let slice = target.get(..n).ok_or("invalid read count")?;
            if self.head.is_none() {
                self.raw_head.extend_from_slice(slice);
                if let Some(pos) = self.raw_head.windows(4).position(|w| w == b"\r\n\r\n") {
                    let leftover = self.raw_head.split_off(pos + 4);
                    self.head = Some(String::from_utf8(std::mem::take(&mut self.raw_head))?);
                    if !leftover.is_empty() {
                        self.push_body_bytes(&leftover)?;
                    }
                }
            } else {
                self.push_body_bytes(slice)?;
            }
            if !pause.is_zero() {
                std::thread::sleep(pause);
            }
        }
        Ok(())
    }

    fn push_body_bytes(&mut self, bytes: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
        self.decoder.push(bytes)?;
        loop {
            match self.decoder.next_step()? {
                broxy_proxy::ChunkStep::Data(part) => {
                    self.decoded.push_str(&String::from_utf8(part)?);
                }
                broxy_proxy::ChunkStep::NeedMore => return Ok(()),
                broxy_proxy::ChunkStep::Complete => {
                    self.complete = true;
                    return Ok(());
                }
            }
        }
    }
}

fn send_sse_get(
    addr: std::net::SocketAddr,
    path: &str,
) -> Result<std::net::TcpStream, Box<dyn std::error::Error>> {
    use std::io::Write;
    let mut sock = std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(3))?;
    sock.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
    sock.set_write_timeout(Some(std::time::Duration::from_secs(5)))?;
    write!(
        sock,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )?;
    sock.flush()?;
    Ok(sock)
}

#[path = "slow.rs"]
mod slow;

#[path = "disconnect.rs"]
mod disconnect;
