//! Body plumbing: one boxed body type, size limits, a metered body that reports bytes and
//! duration when the response finishes, a watched one that records progress, and an HTTP/2
//! stream's idle limit.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::{Body as HttpBody, Frame, SizeHint};

use crate::limits::Activity;

/// Concrete body error. (A bare `Box<dyn Error>` as the body error trips a higher-ranked
/// lifetime inference bug in hyper's server bounds inside spawned tasks.)
#[derive(Debug)]
pub struct BodyError(pub Box<dyn std::error::Error + Send + Sync>);

impl std::fmt::Display for BodyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for BodyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&*self.0)
    }
}

pub type Body = BoxBody<Bytes, BodyError>;

pub fn full(b: impl Into<Bytes>) -> Body {
    Full::new(b.into()).map_err(|e| match e {}).boxed()
}

pub fn empty() -> Body {
    Empty::<Bytes>::new().map_err(|e| match e {}).boxed()
}

pub fn boxed<B>(b: B) -> Body
where
    B: HttpBody<Data = Bytes> + Send + Sync + 'static,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    b.map_err(|e| BodyError(Box::new(e))).boxed()
}

/// `prefix`, already read from a body, then the rest of that body.
pub fn prefixed(prefix: Bytes, rest: Body) -> Body {
    Prefixed {
        prefix: Some(prefix),
        rest,
    }
    .boxed()
}

struct Prefixed {
    prefix: Option<Bytes>,
    rest: Body,
}

impl HttpBody for Prefixed {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        if let Some(p) = self.prefix.take()
            && !p.is_empty()
        {
            return Poll::Ready(Some(Ok(Frame::data(p))));
        }
        Pin::new(&mut self.rest).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.prefix.as_ref().is_none_or(|p| p.is_empty()) && self.rest.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        let inner = self.rest.size_hint();
        let extra = self.prefix.as_ref().map_or(0, |p| p.len() as u64);
        let mut h = SizeHint::new();
        if let Some(u) = inner.upper() {
            h.set_upper(u + extra);
        }
        h.set_lower(inner.lower() + extra);
        h
    }
}

/// Collect at most `limit` bytes; more is an error.
pub async fn collect_limited(body: Body, limit: usize) -> Result<Bytes, BodyError> {
    let limited = http_body_util::Limited::new(body, limit);
    match limited.collect().await {
        Ok(c) => Ok(c.to_bytes()),
        Err(e) => Err(BodyError(e)),
    }
}

#[derive(Debug)]
pub struct TooLarge(pub u64);

impl std::fmt::Display for TooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "request body exceeds the {}-byte cap", self.0)
    }
}

impl std::error::Error for TooLarge {}

/// Does an error chain contain a body-cap violation?
pub fn is_too_large(e: &(dyn std::error::Error + 'static)) -> bool {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(err) = cur {
        if err.is::<TooLarge>() {
            return true;
        }
        cur = err.source();
    }
    false
}

/// Fails the stream once more than `max` bytes have passed (chunked uploads have no
/// Content-Length to check up front).
pub struct Capped {
    inner: Body,
    seen: u64,
    max: u64,
}

impl Capped {
    pub fn new(inner: Body, max: u64) -> Self {
        Capped {
            inner,
            seen: 0,
            max,
        }
    }
}

impl HttpBody for Capped {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        let this = &mut *self;
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    this.seen += data.len() as u64;
                    if this.seen > this.max {
                        return Poll::Ready(Some(Err(BodyError(Box::new(TooLarge(this.max))))));
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            other => other,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Counts bytes and calls `done(bytes, error)` exactly once, when the body ends, fails (with
/// what failed it) or is dropped.
pub struct Metered {
    inner: Body,
    bytes: u64,
    done: Option<Done>,
}

type Done = Box<dyn FnOnce(u64, Option<String>) + Send + Sync>;

impl Metered {
    pub fn new(
        inner: Body,
        done: impl FnOnce(u64, Option<String>) + Send + Sync + 'static,
    ) -> Self {
        Metered {
            inner,
            bytes: 0,
            done: Some(Box::new(done)),
        }
    }

    fn finish(&mut self, error: Option<String>) {
        if let Some(done) = self.done.take() {
            done(self.bytes, error);
        }
    }
}

impl HttpBody for Metered {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        let this = &mut *self;
        let polled = Pin::new(&mut this.inner).poll_frame(cx);
        match &polled {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    this.bytes += data.len() as u64;
                }
            }
            Poll::Ready(None) => this.finish(None),
            Poll::Ready(Some(Err(e))) => this.finish(Some(e.to_string())),
            Poll::Pending => {}
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for Metered {
    fn drop(&mut self) {
        self.finish(None);
    }
}

/// `inner`, then `done(ended)` once: `true` when it ended (read to its end, or dropped with
/// nothing left), `false` when dropped part read.
pub fn finally(inner: Body, done: impl FnOnce(bool) + Send + Sync + 'static) -> Body {
    Finally {
        inner,
        done: Some(Box::new(done)),
    }
    .boxed()
}

struct Finally {
    inner: Body,
    done: Option<Box<dyn FnOnce(bool) + Send + Sync>>,
}

impl HttpBody for Finally {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx);
        if let Poll::Ready(None) = polled
            && let Some(done) = self.done.take()
        {
            done(true);
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for Finally {
    fn drop(&mut self) {
        if let Some(done) = self.done.take() {
            done(self.inner.is_end_stream());
        }
    }
}

/// `inner`, failed once nothing has moved on `activity` for `idle` while it waits on its next
/// frame: what ends one quiet HTTP/2 stream and leaves the connection's others alone.
pub fn idle_limited(inner: Body, activity: Arc<Activity>, idle: Duration) -> Body {
    IdleLimited {
        inner,
        activity,
        idle,
        timer: Box::pin(tokio::time::sleep(idle)),
    }
    .boxed()
}

struct IdleLimited {
    inner: Body,
    activity: Arc<Activity>,
    idle: Duration,
    timer: Pin<Box<tokio::time::Sleep>>,
}

impl HttpBody for IdleLimited {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        if let Poll::Ready(polled) = Pin::new(&mut self.inner).poll_frame(cx) {
            return Poll::Ready(polled);
        }
        loop {
            let still = self.activity.still();
            if still >= self.idle {
                let msg = format!("nothing moved for {}", crate::limits::spell(self.idle));
                return Poll::Ready(Some(Err(BodyError(msg.into()))));
            }
            let at = tokio::time::Instant::now() + (self.idle - still);
            self.timer.as_mut().reset(at);
            if self.timer.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// `inner`, recording each frame's arrival in `activity`.
pub fn watched(inner: Body, activity: Arc<Activity>) -> Body {
    Watched { inner, activity }.boxed()
}

struct Watched {
    inner: Body,
    activity: Arc<Activity>,
}

impl HttpBody for Watched {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx);
        if let Poll::Ready(Some(Ok(_))) = &polled {
            self.activity.touch();
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A body of `frames`, each a data frame of that many bytes, as a chunked upload sends.
    fn chunked(frames: &[usize]) -> Body {
        let frames = frames
            .iter()
            .map(|&n| Ok(Frame::data(Bytes::from(vec![b'x'; n]))))
            .collect();
        FromFrames(std::sync::Mutex::new(frames)).boxed()
    }

    type Frames = std::collections::VecDeque<Result<Frame<Bytes>, BodyError>>;

    /// A body that yields these frames.
    struct FromFrames(std::sync::Mutex<Frames>);

    impl HttpBody for FromFrames {
        type Data = Bytes;
        type Error = BodyError;

        fn poll_frame(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
            Poll::Ready(self.0.lock().unwrap().pop_front())
        }
    }

    #[tokio::test]
    async fn a_capped_body_passes_its_cap_and_fails_one_byte_past() {
        let all = Capped::new(chunked(&[1, 2, 1]), 4).collect().await;
        assert_eq!(all.unwrap().to_bytes().len(), 4);
        let Err(e) = Capped::new(chunked(&[1, 2, 2]), 4).collect().await else {
            panic!("five bytes passed a cap of four");
        };
        assert!(is_too_large(&e), "{e}");
        // Trailers are no body.
        let mut frames: Vec<Result<Frame<Bytes>, BodyError>> =
            vec![Ok(Frame::data(Bytes::from_static(b"abcd")))];
        frames.push(Ok(Frame::trailers(http::HeaderMap::new())));
        let with_trailers = FromFrames(std::sync::Mutex::new(frames.into()));
        assert!(
            Capped::new(with_trailers.boxed(), 4)
                .collect()
                .await
                .is_ok()
        );
    }

    /// What the handler sees when a capped upload fails under hyper's client: the cap, through
    /// hyper's error.
    #[tokio::test]
    async fn a_capped_upload_fails_its_request_as_too_large() {
        let (client, server) = tokio::io::duplex(1 << 16);
        tokio::spawn(async move {
            let service =
                hyper::service::service_fn(|req: http::Request<hyper::body::Incoming>| async {
                    let _ = req.into_body().collect().await;
                    Ok::<_, std::convert::Infallible>(http::Response::new(empty()))
                });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(hyper_util::rt::TokioIo::new(server), service)
                .await;
        });
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(client))
                .await
                .unwrap();
        tokio::spawn(conn);
        let post = |frames: &[usize], max| {
            http::Request::post("/upload")
                .body(Capped::new(chunked(frames), max).boxed())
                .unwrap()
        };
        let ok = sender.send_request(post(&[2, 2], 4)).await;
        assert!(ok.is_ok(), "{ok:?}");
        let Err(e) = sender.send_request(post(&[2, 3], 4)).await else {
            panic!("an upload past its cap went through");
        };
        assert!(is_too_large(&e), "{e:?}");
        assert!(!is_too_large(&std::io::Error::other("reset")));
    }
}
