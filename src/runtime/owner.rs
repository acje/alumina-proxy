//! Single-process shared-readiness owner.
//!
//! The runtime owns the boot-completed storage and one serving loop. It joins
//! DNS freshness and traffic readiness into a single wait by attaching the
//! retained DNS transport to the serving poll, advances the cooperative DNS
//! exchange in bounded turns alongside dispatched traffic, and folds the
//! outstanding DNS deadline into the serving earliest-deadline authority. It
//! allocates nothing after construction: every retained workspace pre-exists
//! from boot and serving construction.

use std::time::{Duration, Instant};

use mio::Token;
use mio::net::TcpListener;

use crate::dns::transport::{STARTUP_WINDOW_SECS, StartupDnsError, TurnResult};
use crate::runtime::reactor::{ServeError, ServingLoop, Shutdown, ShutdownExit};
use crate::runtime::storage::{IncidentClear, ServeStorage, StartupError, StartupOutcome};

/// The bounded number of cooperative DNS advances a single owner turn may make,
/// so a chatty or stalled peer can never starve traffic within a turn.
const DNS_ADVANCE_BOUND: usize = 8;

/// `EX_IOERR` (74): the process exit on an unrecoverable stdout sink write
/// failure latched at the serving owner-turn boundary (F-09) — observability is
/// permanently lost, so the owner exits rather than continue with no external
/// log-loss signal (docs/alumina-proxy.md §F-09).
pub(crate) const EX_IOERR: i32 = 74;

fn emit_terminal_shutdown_finish(
    storage: &mut ServeStorage,
    sample: (Instant, u64),
    status: crate::log::ShutdownStatus,
) {
    let (now, secs) = sample;
    let dropped = storage.log_dropped();
    storage.logs_mut().shutdown_final(secs, status, dropped);
    storage.report_monitor_if_due(now, true);
    storage.logs_mut().drain_sink();
}

/// The pre-attach owner: the retained serving workspaces are preallocated over
/// boot-completed storage, and the startup window runs over that complete
/// owner, exactly as main wires it. It carries no serving loop: [`Self::turn`]
/// and an entry loop only exist on the attached [`Runtime`] returned by the
/// consuming [`Self::attach`], so serving without a listener is
/// unrepresentable (a preallocated owner cannot be turned or served; a second
/// attach is excluded because [`Self::attach`] consumes `self`).
///
/// ```compile_fail,E0599
/// use alumina::runtime::Preallocated;
/// fn probe(owner: Preallocated) {
///     owner.serve();
/// }
/// ```
pub struct Preallocated {
    serving: Box<ServingLoop>,
    dns_token: Token,
}

/// A failed attachment retaining the non-reusable boot owner until process exit.
pub struct AttachFailure {
    error: ServeError,
    owner: Preallocated,
}

impl std::fmt::Debug for AttachFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttachFailure")
            .field("error", &self.error)
            .field("dns_token", &self.owner.dns_token)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Display for AttachFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error.fmt(f)
    }
}

impl std::error::Error for AttachFailure {}

/// Failure before or during attachment of the serving owner.
#[derive(Debug)]
pub enum RuntimeBuildError {
    Preallocate(ServeError),
    Attach(AttachFailure),
}

const _: () = {
    assert!(
        std::mem::size_of::<Preallocated>() <= std::mem::size_of::<(Box<ServingLoop>, Token)>(),
        "preallocated owner must remain one serving box and token"
    );
    assert!(
        std::mem::size_of::<AttachFailure>()
            <= std::mem::size_of::<(Box<ServingLoop>, Token, ServeError)>(),
        "attachment failure must remain bounded by the owner pointer and error"
    );
    assert!(
        std::mem::size_of::<RuntimeBuildError>()
            <= std::mem::size_of::<(Box<ServingLoop>, Token, ServeError, bool)>(),
        "build error must remain bounded by the owner pointer, error and tag"
    );
};

impl std::fmt::Display for RuntimeBuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Preallocate(error) => error.fmt(f),
            Self::Attach(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for RuntimeBuildError {}

impl Preallocated {
    /// Test-only writable handle to the SIGTERM self-pipe retained by the
    /// pre-attach serving workspaces, so host tests drive the exact
    /// signal-observation path (a real self-pipe readable edge) without a
    /// process-wide raise.
    #[cfg(test)]
    pub(crate) const fn wake_signal_test(&mut self) -> Option<&mut std::os::unix::net::UnixStream> {
        self.serving.signal_wake_mut()
    }

    /// Builds the owner's retained serving workspaces over boot-completed
    /// storage and the boot-owned traffic store, before the startup DNS
    /// window runs. The owner is complete except for the startup-opened
    /// listener and the shared DNS registration, which [`Self::attach`] adds
    /// once a serving decision is taken.
    ///
    /// # Errors
    ///
    /// Returns a serve error when the serving poll cannot be created.
    pub fn preallocate(
        storage: ServeStorage,
        traffic: crate::inventory::TrafficStorage,
    ) -> Result<Preallocated, ServeError> {
        let dns_token = ServingLoop::dns_token();
        let serving = Box::new(ServingLoop::preallocate(storage, traffic)?);
        Ok(Preallocated { serving, dns_token })
    }

    /// Arms the production stdout sink (fd 1 nonblocking) on the owner's
    /// retained storage. The binary calls this once after boot, before any
    /// serving stdout write; the library and tests never flip the descriptor.
    ///
    /// # Errors
    ///
    /// Returns the sink preparation error when fd 1 cannot be made nonblocking.
    pub fn prepare_stdout_log_sink(&mut self) -> Result<(), StartupDnsError> {
        self.serving.storage_mut().prepare_stdout_log_sink()
    }

    /// Emits one stdout-only fatal record and performs one bounded drain on
    /// the owner's boot-owned log store, for the post-sink-switch fatal paths
    /// in main that must not write to stderr. The
    /// message is formatted directly into the fixed slot (no heap String).
    pub fn emit_fatal_and_drain(&mut self, args: std::fmt::Arguments<'_>) {
        self.serving.storage_mut().emit_fatal_and_drain(args);
    }

    /// Runs the canonical startup DNS window and readiness decision over the
    /// retained serving poll, exactly as main wires it: the DNS transport is
    /// attached to the shared poll *before* selection so a first-observed
    /// SIGTERM during the window settles as the typed terminated outcome
    /// (never binding a listener) rather than stalling the window. The
    /// listener opens inside, at the moment a serving decision is taken.
    ///
    /// # Errors
    ///
    /// Returns the underlying fatal DNS/readiness error, or `Listener` when
    /// the configured listen socket cannot be bound.
    pub fn run_startup(
        &mut self,
        nameserver: std::net::SocketAddr,
        now0: u64,
    ) -> Result<StartupOutcome, StartupError> {
        self.serving
            .run_startup_window(nameserver, now0, Duration::from_secs(STARTUP_WINDOW_SECS))
    }

    /// The shortened-window startup core for the loopback test seam.
    #[cfg(test)]
    pub(crate) fn run_startup_within(
        &mut self,
        nameserver: std::net::SocketAddr,
        now0: u64,
        window: std::time::Duration,
    ) -> Result<StartupOutcome, StartupError> {
        self.serving.run_startup_window(nameserver, now0, window)
    }

    /// Emits the single typed shutdown record and performs one bounded drain,
    /// for the terminated-startup owner path and process-fatal serving exits
    /// that follow with [`std::process::exit`]: a Drained or Forced verdict is
    /// never silently lost to the immediate exit that drops the log queue.
    pub fn emit_shutdown_and_drain(&mut self) {
        let now = Instant::now();
        let secs = self.serving.storage().cache_secs(now);
        let status = self
            .serving
            .shutdown_exit()
            .map_or(crate::log::ShutdownStatus::Drained, ShutdownExit::status);
        emit_terminal_shutdown_finish(self.serving.storage_mut(), (now, secs), status);
    }

    /// Completes the owner after the startup window opened the listener,
    /// returning the attached owner that owns the serving loop: the listener
    /// is registered and the retained DNS transport attaches to the single
    /// serving poll so one wait observes both DNS freshness and traffic
    /// readiness. Consumes `self`, so the same owner cannot be attached twice.
    ///
    /// # Errors
    ///
    /// Returns an error retaining the owner when listener or shared DNS
    /// registration fails. The caller must exit without dropping that error.
    pub fn attach(mut self, listener: TcpListener) -> Result<Runtime, RuntimeBuildError> {
        if let Err(err) = self.serving.attach_listener(listener) {
            self.serving
                .storage_mut()
                .emit_fatal_and_drain(format_args!("attach listener failed: {err}"));
            return Err(RuntimeBuildError::Attach(AttachFailure {
                error: err,
                owner: self,
            }));
        }
        if let Err(err) = self.serving.attach_dns_shared() {
            self.serving
                .storage_mut()
                .emit_fatal_and_drain(format_args!("attach dns failed: {err}"));
            return Err(RuntimeBuildError::Attach(AttachFailure {
                error: err,
                owner: self,
            }));
        }
        Ok(Runtime {
            serving: self.serving,
            dns_token: self.dns_token,
            #[cfg(test)]
            dns_advances_last_turn: 0,
            #[cfg(test)]
            last_run_poll: None,
        })
    }

    /// The serving engine, for host observation of pre-attach readiness state.
    #[must_use]
    pub const fn serving(&self) -> &ServingLoop {
        &self.serving
    }
}

/// The attached shared-readiness owner: one process owner whose single wait
/// sees both DNS freshness and traffic readiness, and whose turn policy
/// decides when DNS work is due (a freshness event, a send that can proceed
/// without waiting, or the exchange deadline). Constructed only by the
/// consuming [`Preallocated::attach`] or the equivalent [`Runtime::new`], so
/// it always owns an attached listener and all `sized` serving workspaces:
/// the serve loop and per-turn dispatch are reachable only here.
pub struct Runtime {
    serving: Box<ServingLoop>,
    dns_token: Token,
    /// Test-only count of cooperative DNS advances actually made on the most
    /// recent owner turn, so fixtures assert the eight-step turn bound against
    /// an observable counter rather than inferring it from the step label.
    #[cfg(test)]
    pub(crate) dns_advances_last_turn: usize,
    /// Test-only serving poll timeout `turn` last handed to the reactor.
    #[cfg(test)]
    pub(crate) last_run_poll: Option<Duration>,
}

impl Runtime {
    /// Builds the attached owner over boot-completed storage, the boot-owned
    /// traffic store, and an already-bound listener, attaching the retained
    /// DNS transport to the single serving poll. Equivalent to
    /// [`Preallocated::preallocate`] then [`Preallocated::attach`].
    ///
    /// # Errors
    ///
    /// Returns a preallocation error or an attachment error retaining the owner.
    /// After an attachment error the caller must exit without dropping it.
    pub fn new(
        storage: ServeStorage,
        listener: TcpListener,
        traffic: crate::inventory::TrafficStorage,
    ) -> Result<Runtime, RuntimeBuildError> {
        Preallocated::preallocate(storage, traffic)
            .map_err(RuntimeBuildError::Preallocate)?
            .attach(listener)
    }

    /// The serving engine, for host observation.
    #[must_use]
    pub const fn serving(&self) -> &ServingLoop {
        &self.serving
    }

    /// Test-only mutable handle to the serving engine, so the allocation
    /// witness injects an established relay and drives the exact self-pipe
    /// shutdown through [`Self::turn`] (the production path) rather than a
    /// detached helper.
    #[cfg(all(test, feature = "alloc-witness"))]
    pub(crate) fn serving_mut(&mut self) -> &mut ServingLoop {
        &mut self.serving
    }

    /// The token the retained DNS source is attached under on the single poll.
    #[must_use]
    pub const fn dns_token(&self) -> Token {
        self.dns_token
    }

    /// The owner's shutdown phase, for host observation of the lifecycle.
    #[must_use]
    pub const fn shutdown(&self) -> Shutdown {
        self.serving.shutdown()
    }

    /// One owner turn: a single wait over DNS freshness and traffic readiness
    /// (the serving poll carries both), then dispatch and a bounded
    /// cooperative DNS advance when DNS work is due, then a re-alignment of
    /// the shared DNS interest to its phase. The wait never outlives the
    /// outstanding exchange because the deadline is folded into the serving
    /// timeout. During shutdown the cooperative DNS turn is skipped entirely:
    /// the retained transport was cancelled at the first SIGTERM and no DNS
    /// deadline may outlive it or delay the drain.
    ///
    /// After the serving drain, an unrecoverable stdout sink failure (F-09) is
    /// observed via `sink_has_failed` on the log store; while shutdown has not
    /// begun the process exits with `EX_IOERR` (74) instead of continuing to
    /// serve on a permanently failed sink. Once shutdown has begun the drain
    /// carries no exit: the process terminates by the shutdown verdict alone
    /// and the shutdown drains stay exit-free.
    ///
    /// # Errors
    ///
    /// Returns a serve error when the poll, a registration, or a cooperative
    /// DNS turn fails.
    pub fn turn(&mut self, timeout: Option<Duration>) -> Result<(), ServeError> {
        let run_timeout = self.effective_poll_timeout(timeout);
        #[cfg(test)]
        {
            self.last_run_poll = run_timeout;
        }
        self.serving.run_once(run_timeout)?;
        #[cfg(test)]
        {
            self.dns_advances_last_turn = 0;
        }
        let mut clear: Option<IncidentClear> = None;
        if !self.serving.is_shutdown() {
            self.serving
                .storage_mut()
                .prepare_serving_dns_turn()
                .map_err(ServeError::from)?;
            let event_seen = self.serving.take_dns_event();
            let sendable = self.dns_sendable_without_wait();
            let deadline_due = self.dns_deadline_due();
            if event_seen || sendable || deadline_due {
                clear = self.cooperative_dns_turn()?;
            }
            self.serving.sync_dns_shared()?;
        }
        self.serving
            .storage_mut()
            .report_monitor_if_due(Instant::now(), false);
        self.serving
            .storage_mut()
            .report_incident_if_due_inner(Instant::now(), clear);
        self.serving.storage_mut().logs_mut().drain_sink();
        if !self.serving.is_shutdown() && self.serving.storage().logs().sink_has_failed() {
            std::process::exit(EX_IOERR);
        }
        Ok(())
    }

    /// Enter the serving loop for the process lifetime: the attached listener
    /// keeps the owner taking single waits over DNS freshness and traffic
    /// readiness and dispatching bounded turns. The owner is always attached
    /// by construction ([`Preallocated::attach`] or [`Runtime::new`]).
    ///
    /// The loop never yields `Ok`: [`std::convert::Infallible`] is
    /// uninhabited, so a caller cannot mistake a returned `Ok` for a clean
    /// serving exit. On shutdown the owner exits in place with
    /// [`std::process::exit`], which skips the owner's destructors, so the
    /// boot-owned heap (traffic store, serving workspaces, log queue, retained
    /// DNS transport) is never freed before the operating system reclaims it
    /// at process exit (§Lifecycle): a clean drain exits 0, and a
    /// deadline-forced closure of remaining sockets exits `EX_SOFTWARE` (70).
    ///
    /// # Errors
    ///
    /// Returns a poll or DNS turn error; the caller must exit without dropping the retained owner.
    pub fn serve(&mut self) -> Result<std::convert::Infallible, ServeError> {
        loop {
            if let Err(err) = self.turn(None) {
                self.serving
                    .storage_mut()
                    .emit_fatal_and_drain(format_args!("serving failed: {err}"));
                return Err(err);
            }
            if let Some(exit) = self.serving.shutdown_exit() {
                self.emit_shutdown_record_and_drain(exit);
                std::process::exit(exit.code());
            }
        }
    }

    /// Emits the single typed shutdown record and performs one bounded drain
    /// for a settled forced or drained serving exit, before the immediate
    /// [`std::process::exit`] in [`Self::serve`] drops the retained log
    /// queue. The production serving loop and the allocation witness share
    /// this exact path, so a forced-closure failure is never silently lost to
    /// an exit while the drain still bounds a stalled sink.
    pub(crate) fn emit_shutdown_record_and_drain(&mut self, exit: ShutdownExit) {
        let now = Instant::now();
        let secs = self.serving.storage().cache_secs(now);
        emit_terminal_shutdown_finish(self.serving.storage_mut(), (now, secs), exit.status());
    }

    /// DNS work is due without a freshness event when the outstanding exchange
    /// can proceed on its own (the next write attempts without waiting) and
    /// must not be starved by a quiet traffic set.
    fn dns_sendable_without_wait(&self) -> bool {
        self.serving.storage().dns().has_active_exchange()
            && !self.serving.storage().dns().needs_wait()
    }

    /// DNS work is due at the exchange deadline so a stalled exchange settles
    /// as the counted failure it is rather than parking the owner forever.
    fn dns_deadline_due(&self) -> bool {
        self.serving
            .storage()
            .dns()
            .exchange_deadline()
            .is_some_and(|d| d <= Instant::now())
    }

    /// The poll timeout for one owner turn: while an active exchange is
    /// sendable without waiting, a quiet traffic set must not stall it to its
    /// deadline, so the wait is zeroed and the owner re-advances on its own;
    /// otherwise the caller-provided timeout stands (internal deadlines are
    /// folded by the reactor).
    fn effective_poll_timeout(&self, timeout: Option<Duration>) -> Option<Duration> {
        if self.dns_sendable_without_wait() {
            Some(Duration::ZERO)
        } else {
            timeout
        }
    }

    fn cooperative_dns_turn(&mut self) -> Result<Option<IncidentClear>, ServeError> {
        for _ in 0..DNS_ADVANCE_BOUND {
            #[cfg(test)]
            {
                self.dns_advances_last_turn += 1;
            }
            let (result, clear) = self.serving.storage_mut().advance_dns_serving()?;
            match result {
                Some(TurnResult::Pending) => {}
                None
                | Some(TurnResult::Published(_) | TurnResult::Failed(_) | TurnResult::Superseded) =>
                {
                    return Ok(clear);
                }
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests;
