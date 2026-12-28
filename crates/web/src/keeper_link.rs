//! The line to the keeper: one JSON line each way. One thread reads it and hands each answer to
//! whoever waits for its id, one thread writes. Web ends as soon as the keeper goes away.

use std::collections::HashMap;
use std::io::{self, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};

use wgrest_core::code::Code;
use wgrest_core::wire::{Answer, Auth, Do, Listen, Message, Reply, Unwatch, Via, MAX_LINE};

use crate::session::slow_down;

/// How long the keeper may take for one answer: it asks ForestVPN again for 15 seconds, and the
/// last of those answers may take 20.
const ANSWER: Duration = Duration::from_secs(40);
/// The most bytes that wait for a keeper that is busy: people who give up leave theirs behind.
const QUEUE: usize = 2 * MAX_LINE;

/// Reads from the keeper with the sockets it passes: `sys::receive_with_handles`, given by the
/// binary, since this crate has no unsafe code.
pub type Receive = fn(&UnixStream, &mut [u8]) -> io::Result<(usize, Vec<OwnedFd>)>;

/// The sockets to serve on, as the keeper sends them.
pub type Listens = UnboundedReceiver<(Listen, Vec<OwnedFd>)>;

#[derive(Default)]
struct Waiting {
    by_id: HashMap<u64, Waiter>,
    /// The keeper is gone: nobody waits any more.
    over: bool,
}

struct Waiter {
    answers: UnboundedSender<Answer>,
    watch: bool,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The keeper's end as web holds it.
pub struct KeeperLink {
    out: std::sync::mpsc::Sender<Vec<u8>>,
    /// Bytes in `out`.
    queued: Arc<AtomicUsize>,
    waiting: Arc<Mutex<Waiting>>,
    ids: AtomicUsize,
}

/// A watch that runs: its answers, and the end of it at the keeper once dropped.
pub struct Watch {
    link: Arc<KeeperLink>,
    id: u64,
    via: Via,
    auth: Option<Auth>,
    /// The first document and each one after a change; none once the login has ended.
    pub answers: UnboundedReceiver<Answer>,
}

impl Drop for Watch {
    fn drop(&mut self) {
        lock(&self.link.waiting).by_id.remove(&self.id);
        let act = Do::Unwatch(Unwatch { id: self.id });
        // Nobody waits for the answer.
        let _ = self
            .link
            .send(self.link.next(), self.via.clone(), self.auth.take(), act);
    }
}

/// Forgets who waited for an answer, also when the request ended before it came.
struct Forget<'a>(&'a Mutex<Waiting>, u64);

impl Drop for Forget<'_> {
    fn drop(&mut self) {
        lock(self.0).by_id.remove(&self.1);
    }
}

/// One line at a time, with the sockets that came with it.
fn read(
    stream: &UnixStream,
    receive: Receive,
    waiting: &Mutex<Waiting>,
    listens: &UnboundedSender<(Listen, Vec<OwnedFd>)>,
) -> io::Result<()> {
    let (mut line, mut handles) = (Vec::new(), Vec::new());
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let (got, mut more) = receive(stream, &mut buffer)?;
        handles.append(&mut more);
        if got == 0 {
            return Ok(());
        }
        let mut rest = buffer.get(..got).unwrap_or_default();
        while let Some(end) = rest.iter().position(|b| *b == b'\n') {
            let (head, tail) = rest.split_at(end);
            line.extend_from_slice(head);
            rest = tail.get(1..).unwrap_or_default();
            let reply = Reply::read(&line)?;
            line.clear();
            match reply.reply {
                Answer::Stop => return Ok(()),
                Answer::Listen(listen) if reply.id == 0 => {
                    if listen.sockets.len() != handles.len() {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    let _ = listens.send((listen, std::mem::take(&mut handles)));
                }
                answer => {
                    let mut waiting = lock(waiting);
                    let Some(waiter) = waiting.by_id.get(&reply.id) else {
                        continue;
                    };
                    // An error ends a watch.
                    let last = waiter.watch && matches!(answer, Answer::Error(_));
                    let _ = waiter.answers.send(answer);
                    if last {
                        waiting.by_id.remove(&reply.id);
                    }
                }
            }
        }
        line.extend_from_slice(rest);
        if line.len() > MAX_LINE {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
}

impl KeeperLink {
    /// Takes the socket; `ended` is called when the keeper is gone or says stop.
    pub fn start(
        stream: UnixStream,
        receive: Receive,
        ended: fn(),
    ) -> io::Result<(Arc<Self>, Listens)> {
        let waiting = Arc::new(Mutex::new(Waiting::default()));
        let (listens, listen) = mpsc::unbounded_channel();
        let (out, lines) = std::sync::mpsc::channel::<Vec<u8>>();
        let mut writer = stream.try_clone()?;
        let queued = Arc::new(AtomicUsize::new(0));
        let written = queued.clone();
        thread::Builder::new().spawn(move || {
            for line in lines {
                if let Err(e) = writer.write_all(&line) {
                    eprintln!("keeper: {e}");
                    ended();
                    break;
                }
                written.fetch_sub(line.len(), Ordering::Relaxed);
            }
        })?;
        let shared = waiting.clone();
        thread::Builder::new().spawn(move || {
            if let Err(e) = read(&stream, receive, &shared, &listens) {
                eprintln!("keeper: {e}");
            }
            let mut shared = lock(&shared);
            shared.over = true;
            shared.by_id.clear();
            drop(shared);
            ended();
        })?;
        let link = Self {
            out,
            queued,
            waiting,
            ids: AtomicUsize::new(1),
        };
        Ok((Arc::new(link), listen))
    }

    fn next(&self) -> u64 {
        // MIPS has no 64-bit atomics.
        self.ids.fetch_add(1, Ordering::Relaxed) as u64
    }

    /// Refuses a line that the keeper would not take, which would end the talk and web with it,
    /// and one too many while the keeper is busy, unless it ends something.
    fn send(&self, id: u64, via: Via, auth: Option<Auth>, act: Do) -> Result<(), Code> {
        let via = Some(via);
        let end = match &act {
            Do::Unwatch(_) => true,
            Do::WebReport(report) => report.download.is_none(),
            _ => false,
        };
        let line = serde_json::to_vec(&Message { id, via, auth, act });
        let Some(mut line) = line.ok().filter(|l| l.len() <= MAX_LINE) else {
            return Err(Code::TooLarge);
        };
        line.push(b'\n');
        if !end && self.queued.load(Ordering::Relaxed) + line.len() > QUEUE {
            return Err(Code::SlowDown);
        }
        self.queued.fetch_add(line.len(), Ordering::Relaxed);
        let _ = self.out.send(line);
        Ok(())
    }

    /// Registers a waiter; none once the keeper is gone.
    fn wait(&self, id: u64, watch: bool) -> Option<UnboundedReceiver<Answer>> {
        let (answers, receiver) = mpsc::unbounded_channel();
        let mut waiting = lock(&self.waiting);
        if waiting.over {
            return None;
        }
        waiting.by_id.insert(id, Waiter { answers, watch });
        Some(receiver)
    }

    /// Sends one message and waits for its answer; none means the keeper is away.
    pub async fn ask(&self, via: Via, auth: Option<Auth>, act: Do) -> Option<Answer> {
        let id = self.next();
        let mut answers = self.wait(id, false)?;
        let _forget = Forget(&self.waiting, id);
        if let Err(code) = self.send(id, via, auth, act) {
            return Some(Answer::Error(match code {
                Code::SlowDown => slow_down(5),
                code => code.into(),
            }));
        }
        let answer = tokio::time::timeout(ANSWER, answers.recv()).await;
        answer.ok().flatten()
    }

    /// Starts a watch. Its first answer is the document or the refusal.
    pub fn watch(self: &Arc<Self>, via: Via, auth: Option<Auth>, act: Do) -> Option<Watch> {
        let id = self.next();
        let answers = self.wait(id, true)?;
        let watch = Watch {
            link: self.clone(),
            id,
            via: via.clone(),
            auth: auth.clone(),
            answers,
        };
        self.send(id, via, auth, act).ok()?;
        Some(watch)
    }

    /// Ends every watch at this end, so that no stream outlives a login that was just ended.
    /// Whoever is still logged in asks again.
    pub fn end_watches(&self) {
        lock(&self.waiting).by_id.retain(|_, waiter| !waiter.watch);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::future::{poll_fn, Future};
    use std::io::Read;
    use std::task::Poll;

    use wgrest_core::model::Secret;
    use wgrest_core::wire::{Job, JobKind, LinkCode, WebReport};

    use super::*;

    fn receive(mut stream: &UnixStream, bytes: &mut [u8]) -> io::Result<(usize, Vec<OwnedFd>)> {
        Ok((stream.read(bytes)?, Vec::new()))
    }

    fn link() -> (Arc<KeeperLink>, UnixStream) {
        let (web, keeper) = UnixStream::pair().unwrap();
        (KeeperLink::start(web, receive, || {}).unwrap().0, keeper)
    }

    fn via() -> Via {
        Via {
            ip: None,
            https: false,
            connection: 0,
            host: None,
        }
    }

    fn run<T>(work: impl Future<Output = T>) -> T {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build();
        runtime.unwrap().block_on(work)
    }

    #[test]
    fn a_question_that_is_given_up_leaves_nothing_behind() {
        let (link, _keeper) = link();
        run(async {
            let mut ask = Box::pin(link.ask(via(), None, Do::Hello));
            let once = poll_fn(|c| Poll::Ready(ask.as_mut().poll(c).is_pending()));
            assert!(once.await);
            assert_eq!(lock(&link.waiting).by_id.len(), 1);
        });
        assert_eq!(lock(&link.waiting).by_id.len(), 0);
    }

    #[test]
    fn a_keeper_that_does_not_read_is_not_sent_ever_more() {
        let (link, _keeper) = link();
        let refused = run(async {
            for given_up in 0..500 {
                let code = Secret::new("a".repeat(60_000));
                let act = Do::LinkOpen(LinkCode { code });
                let mut ask = Box::pin(link.ask(via(), None, act));
                let once = poll_fn(|c| Poll::Ready(ask.as_mut().poll(c)));
                if let Poll::Ready(answer) = once.await {
                    return Some((given_up, answer));
                }
            }
            None
        });
        let (given_up, answer) = refused.unwrap();
        assert!(given_up > 100, "{given_up}");
        let Some(Answer::Error(refused)) = answer else {
            panic!("{answer:?}");
        };
        assert_eq!(refused.code, Code::SlowDown);
        // Else the page shows a download that is over until the next report, which can be a day.
        let send = |report| link.send(0, via(), None, Do::WebReport(report));
        let job = Some(Job {
            kind: JobKind::Download,
            done: 1,
            total: 2,
            failed: None,
        });
        let going = WebReport {
            download: job,
            ..Default::default()
        };
        assert!((0..1000).any(|_| send(going.clone()).is_err()));
        assert_eq!(send(WebReport::default()), Ok(()));
    }

    #[test]
    fn a_line_that_the_keeper_would_not_take_is_not_sent() {
        let (link, mut keeper) = link();
        // Something reads, or a broken sender would wait for ever.
        let reader = thread::spawn(move || {
            keeper.set_read_timeout(Some(Duration::from_millis(300)))?;
            keeper.read(&mut [0])
        });
        let code = Secret::new("a".repeat(MAX_LINE));
        let act = Do::LinkOpen(LinkCode { code });
        let answer = run(link.ask(via(), None, act));
        assert_eq!(answer, Some(Answer::Error(Code::TooLarge.into())));
        assert!(reader.join().unwrap().is_err(), "something was sent");
    }
}
