//! Per-direction buffering and half-close order. The only platform boundary
//! is polling an endpoint. The state machine chooses the exact byte slices.
use vstd::prelude::*;

#[rustfmt::skip]
verus! {

pub(super) enum Fault { ZeroWrite, InvalidCount }

// None means Pending. Reads may replace drained storage and expose exactly the filled bytes.
// Successful writes acknowledge the indicated prefix of the offered slice.
pub(super) trait Endpoints {
    type Error;
    fn read(&mut self, buf: &mut Vec<u8>, written: usize) -> Option<Result<usize, Self::Error>>;
    fn write(&mut self, buf: &[u8]) -> Option<Result<usize, Self::Error>>;
    fn shutdown(&mut self) -> Option<Result<(), Self::Error>>;
    fn fault(kind: Fault) -> Self::Error;
}

enum Phase { Reading, Writing { position: usize, length: usize }, ShuttingDown, Done }

// A read of zero bytes is EOF. Unacknowledged writes retain the offered slice
// and a count of zero. These observations are erased from the native binary.
#[cfg_attr(not(verus_only), allow(dead_code))]
ghost struct Events {
    read: Option<Seq<u8>>,
    write: Option<(Seq<u8>, nat)>,
    shutdown_ready: Option<bool>,
}

pub(super) struct CopyDirection {
    buffer: Vec<u8>,
    phase: Phase,
    transferred: usize,
    read: Ghost<Seq<u8>>,
    written: Ghost<Seq<u8>>,
    eof: Ghost<bool>,
    events: Ghost<Events>,
}

// Rust's counter wraps on both checked and optimized builds. The logical
// history retains the full count on 32-bit and 64-bit targets.
fn advance_count(count: usize, n: usize, Ghost(total): Ghost<nat>) -> (next: usize)
    requires count == (total as int) % (usize::MAX as int + 1),
    ensures next == (total + n) as int % (usize::MAX as int + 1),
{
    let ghost modulus = usize::MAX as int + 1;
    proof {
        vstd::arithmetic::div_mod::lemma_add_mod_noop(total as int, n as int, modulus);
        if count + n >= modulus {
            vstd::arithmetic::div_mod::lemma_mod_add_multiples_vanish(count + n - modulus, modulus);
        }
    }
    count.wrapping_add(n)
}

impl CopyDirection {
    pub(super) fn new() -> (d: Self)
        ensures d.valid(), d.initial(),
    {
        Self {
            buffer: Vec::new(), phase: Phase::Reading, transferred: 0,
            read: Ghost(Seq::empty()), written: Ghost(Seq::empty()), eof: Ghost(false),
            events: Ghost(Events { read: None, write: None, shutdown_ready: None }),
        }
    }

    // Only Writing owns an unwritten suffix. Never lend that storage to another stream.
    pub(super) fn take_spare(&mut self) -> (spare: Vec<u8>)
        requires old(self).valid(),
        ensures final(self).valid(), Self::released(*old(self), *final(self), spare),
    {
        if matches!(self.phase, Phase::Writing { .. }) {
            Vec::new()
        } else {
            let mut spare = Vec::new();
            core::mem::swap(&mut self.buffer, &mut spare);
            spare
        }
    }

    pub(super) fn read_ended(&self) -> (ended: bool)
        requires self.valid(),
        ensures ended == self.has_eof(),
    {
        matches!(self.phase, Phase::ShuttingDown | Phase::Done)
    }

    pub(super) fn transferred(&self) -> (n: usize)
        requires self.valid(),
        ensures n == self.written_count(),
    { self.transferred }

    pub(super) fn is_done(&self) -> (done: bool)
        ensures done == self.finished(),
    {
        matches!(self.phase, Phase::Done)
    }

    // Polling each endpoint at most once lets the other direction and timer
    // run even when the reader and writer are continuously ready.
    pub(super) fn poll_step<I: Endpoints>(&mut self, io: &mut I, last_error: &mut Option<I::Error>)
        -> (outcome: Result<bool, I::Error>)
        requires old(self).valid(),
        ensures
            final(self).valid(),
            Self::transition(*old(self), *final(self), outcome.is_err()),
            outcome matches Ok(progress) ==> progress == Self::made_progress(*old(self), *final(self)),
            old(self).finished() ==> outcome == Ok(false),
    {
        self.events = Ghost(Events { read: None, write: None, shutdown_ready: None });
        let mut progress = false;
        if matches!(self.phase, Phase::Reading) {
            let poll = io.read(&mut self.buffer, self.transferred);
            let length = match poll {
                None => return Ok(false),
                Some(Err(e)) => return Err(e),
                Some(Ok(n)) => n,
            };
            if length != self.buffer.len() { return Err(I::fault(Fault::InvalidCount)); }
            let ghost bytes = self.buffer@[..length];
            self.read = Ghost(self.read@ + bytes);
            self.events = Ghost(Events { read: Some(bytes), ..self.events@ });
            if length == 0 {
                assert(bytes == Seq::<u8>::empty());
                self.eof = Ghost(true);
                self.phase = Phase::ShuttingDown;
            } else {
                self.phase = Phase::Writing { position: 0, length };
            }
            progress = true;
        }

        match self.phase {
            Phase::Writing { position, length } => {
                let offer = &self.buffer[position..length];
                assert(offer@ == self.read@[self.written@.len()..]);
                self.events = Ghost(Events { write: Some((offer@, 0)), ..self.events@ });
                let n = match io.write(offer) {
                    None => return Ok(progress),
                    Some(Err(e)) => return Err(e),
                    Some(Ok(n)) => n,
                };
                if n == 0 { return Err(I::fault(Fault::ZeroWrite)); }
                if n > offer.len() { return Err(I::fault(Fault::InvalidCount)); }
                let ghost previous = self.written@;
                self.written = Ghost(previous + offer@[..n]);
                self.events = Ghost(Events { write: Some((offer@, n as nat)), ..self.events@ });
                let next = position + n;
                self.transferred = advance_count(self.transferred, n, Ghost(previous.len()));
                proof {
                    assert(self.read@ =~= self.written@ + self.buffer@[next..length]);
                }
                self.phase = if next == length { Phase::Reading } else { Phase::Writing { position: next, length } };
                progress = true;
            },
            Phase::ShuttingDown => {
                let shutdown = io.shutdown();
                self.events = Ghost(Events { shutdown_ready: Some(shutdown.is_some()), ..self.events@ });
                if let Some(result) = shutdown {
                    if let Err(e) = result { *last_error = Some(e); }
                    self.phase = Phase::Done;
                    progress = true;
                }
            },
            Phase::Reading | Phase::Done => {},
        }
        Ok(progress)
    }
}

impl CopyDirection {
    pub(super) closed spec fn valid(&self) -> bool {
        &&& self.written@.is_prefix_of(self.read@)
        &&& self.transferred == (self.written@.len() as int) % (usize::MAX as int + 1)
        &&& match self.phase {
            Phase::Reading => !self.eof@ && self.written@ == self.read@,
            Phase::Writing {position, length} =>
                !self.eof@ && position < length <= self.buffer.len()
                    && self.read@ == self.written@ + self.buffer@[position..length],
            Phase::ShuttingDown | Phase::Done => self.eof@ && self.written@ == self.read@,
        }
    }

    pub(super) closed spec fn released(before: Self, after: Self, spare: Vec<u8>) -> bool {
        &&& after.phase == before.phase
        &&& after.read == before.read
        &&& after.written == before.written
        &&& after.transferred == before.transferred
        &&& if before.phase is Writing {
            after == before && spare.len() == 0
        } else {
            after.buffer.len() == 0 && spare == before.buffer
        }
    }

    pub(super) closed spec fn initial(&self) -> bool {
        self.valid() && !self.eof@ && self.read@ == Seq::<u8>::empty() && self.written@ == self.read@
    }

    pub(super) closed spec fn has_eof(&self) -> bool { self.eof@ }
    pub(super) closed spec fn finished(&self) -> bool { self.phase is Done }

    pub(super) closed spec fn written_count(&self) -> int {
        (self.written@.len() as int) % (usize::MAX as int + 1)
    }

    pub(super) closed spec fn made_progress(before: Self, after: Self) -> bool {
        ||| before.read@.len() < after.read@.len()
        ||| before.written@.len() < after.written@.len()
        ||| !before.has_eof() && after.has_eof()
        ||| !before.finished() && after.finished()
    }

    // The actual write call offers every outstanding byte and only its
    // acknowledged prefix advances the history, even after a short write.
    pub(super) closed spec fn transition(before: Self, after: Self, failed: bool) -> bool {
        &&& after.read@ == before.read@ + after.events@.read.unwrap_or(Seq::empty())
        &&& after.eof@ == (before.eof@ || after.events@.read == Some(Seq::<u8>::empty()))
        &&& match after.events@.write {
            Some((offer, accepted)) => {
                &&& accepted <= offer.len()
                &&& offer == after.read@[before.written@.len()..]
                &&& after.written@ == before.written@ + offer[..accepted]
            },
            None => after.written@ == before.written@,
        }
        &&& after.events@.shutdown_ready.is_some() ==> after.eof@ && after.read@ == after.written@
        &&& after.finished() == (before.finished() || after.events@.shutdown_ready == Some(true))
        &&& failed ==> after.written@ == before.written@
    }
}

} // verus!
