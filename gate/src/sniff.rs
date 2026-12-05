//! What a client speaks, told by its first bytes before the gate serves the connection; the
//! bytes read to tell are read again by whatever serves it ([`Rewind`]).

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

/// The client preface of HTTP/2 with prior knowledge (RFC 9113 §3.4): how h2c opens.
const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Opening {
    Tls,
    /// HTTP/2 with prior knowledge.
    H2c,
    Http1,
    Ssh,
    Other,
}

/// How each opening the gate tells starts, besides TLS (a handshake record, `0x16`). None is
/// longer than the preface, which [`read`] relies on.
const STARTS: &[(&[u8], Opening)] = &[
    (H2_PREFACE, Opening::H2c),
    (b"SSH-", Opening::Ssh),
    (b"GET ", Opening::Http1),
    (b"POST", Opening::Http1),
    (b"PUT ", Opening::Http1),
    (b"HEAD", Opening::Http1),
    (b"DELE", Opening::Http1),
    (b"OPTI", Opening::Http1),
    (b"PATC", Opening::Http1),
    (b"CONN", Opening::Http1),
    (b"TRAC", Opening::Http1),
];

/// How a connection whose first bytes are `b` opens; None while they are too few to tell (the
/// start of an opening, such as `PRI * HTTP/2` of the preface, or `P` of it and of `POST`).
pub fn opening(b: &[u8]) -> Option<Opening> {
    if b.first() == Some(&0x16) {
        return Some(Opening::Tls);
    }
    if let Some((_, o)) = STARTS.iter().find(|(start, _)| b.starts_with(start)) {
        return Some(*o);
    }
    if STARTS.iter().any(|(start, _)| start.starts_with(b)) {
        return None;
    }
    Some(Opening::Other)
}

/// Read `io` until its first bytes tell how it opens, within `wait`: the opening, and `io`
/// with those bytes to be read again. None when it closed or went quiet before they told.
pub async fn read<IO>(mut io: IO, wait: Duration) -> Option<(Opening, Rewind<IO>)>
where
    IO: AsyncRead + Unpin,
{
    let mut head = [0u8; H2_PREFACE.len()];
    let mut n = 0;
    let told = tokio::time::timeout(wait, async {
        loop {
            let got = io.read(&mut head[n..]).await.ok()?;
            if got == 0 {
                return None;
            }
            n += got;
            if let Some(o) = opening(&head[..n]) {
                return Some(o);
            }
        }
    })
    .await
    .ok()??;
    let rewind = Rewind {
        head: head[..n].to_vec(),
        at: 0,
        io,
    };
    Some((told, rewind))
}

/// `io` with `head`, bytes already read from it, read first.
pub struct Rewind<IO> {
    head: Vec<u8>,
    at: usize,
    io: IO,
}

impl<IO: AsyncRead + Unpin> AsyncRead for Rewind<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.at < this.head.len() {
            let n = buf.remaining().min(this.head.len() - this.at);
            buf.put_slice(&this.head[this.at..this.at + n]);
            this.at += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.io).poll_read(cx, buf)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for Rewind<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// Why SSH to `host:port` was refused: only `[credentials.ssh]`'s tunnel rules let it out.
pub fn ssh_refused(host: &str, port: u16) -> String {
    format!(
        "SSH to {host}:{port} was refused; `[credentials.ssh] hosts` lists where git over SSH may go"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    use tokio::io::AsyncWriteExt;

    #[test]
    fn the_h2c_preface_is_told_whole_and_waited_for_in_part() {
        let mut h2c = H2_PREFACE.to_vec();
        // The client's SETTINGS frame follows it.
        h2c.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
        assert_eq!(opening(&h2c), Some(Opening::H2c));
        assert_eq!(opening(H2_PREFACE), Some(Opening::H2c));
        for n in 1..H2_PREFACE.len() {
            assert_eq!(opening(&H2_PREFACE[..n]), None, "{n} bytes");
        }
        assert_eq!(opening(b"PRI * HTTP/1.1\r\n\r\n"), Some(Opening::Other));
        assert_eq!(
            opening(b"PRI * HTTP/2.0\r\n\r\nXX\r\n\r\n"),
            Some(Opening::Other)
        );
    }

    #[test]
    fn other_openings_are_told_by_their_first_bytes() {
        assert_eq!(opening(&[0x16, 0x03, 0x01]), Some(Opening::Tls));
        assert_eq!(opening(b"POST / HTTP/1.1\r\n"), Some(Opening::Http1));
        assert_eq!(opening(b"SSH-2.0-OpenSSH\r\n"), Some(Opening::Ssh));
        assert_eq!(opening(b"PO"), None);
        assert_eq!(opening(&[0x01, 0x02, 0x03, 0xff]), Some(Opening::Other));
        assert_eq!(opening(b"PX"), Some(Opening::Other));
    }

    #[tokio::test]
    async fn the_bytes_read_to_tell_are_read_again() {
        let (mut client, gate) = tokio::io::duplex(64);
        let sent = tokio::spawn(async move {
            client.write_all(&H2_PREFACE[..10]).await.unwrap();
            tokio::task::yield_now().await;
            client.write_all(&H2_PREFACE[10..]).await.unwrap();
            client.write_all(b"frames").await.unwrap();
        });
        let (told, mut io) = read(gate, Duration::from_secs(5)).await.unwrap();
        sent.await.unwrap();
        assert_eq!(told, Opening::H2c);
        let mut all = vec![0u8; H2_PREFACE.len() + 6];
        io.read_exact(&mut all).await.unwrap();
        assert_eq!(&all[..H2_PREFACE.len()], H2_PREFACE);
        assert_eq!(&all[H2_PREFACE.len()..], b"frames");
    }

    #[tokio::test]
    async fn a_client_that_ends_before_its_bytes_tell_is_none() {
        let (mut client, gate) = tokio::io::duplex(64);
        client.write_all(b"PRI * HTTP").await.unwrap();
        drop(client);
        assert!(read(gate, Duration::from_secs(5)).await.is_none());
    }
}
