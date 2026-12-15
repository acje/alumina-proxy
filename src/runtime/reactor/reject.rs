use std::time::Instant;

use crate::enforcement::policy::AnyIllegalCause;
use crate::inspection::client_hello::HelloRejectReason;
use crate::log::RejectReason;
use crate::names::hostname::ApprovedHostname;

use super::Refusal;
use super::{ServingLoop, SlotStage};

impl ServingLoop {
    pub(super) fn refuse(&mut self, index: usize, refusal: Refusal) {
        let hostname = self.slots[index].approved;
        self.refuse_impl(index, refusal, hostname);
    }

    /// Refuses a connection whose requested hostname is known but whose slot
    /// has not yet been approved (the pre-Peer refusal sites): the
    /// hostname is carried into the reject telemetry without setting
    /// `slot.approved`.
    pub(super) fn refuse_with_hostname(
        &mut self,
        index: usize,
        refusal: Refusal,
        hostname: ApprovedHostname,
    ) {
        self.refuse_impl(index, refusal, Some(hostname));
    }

    fn refuse_impl(&mut self, index: usize, refusal: Refusal, hostname: Option<ApprovedHostname>) {
        let wire = refusal.descriptor();
        self.emit_reject(index, wire.reason, hostname);
        if self.block_all_latched() {
            self.close_slot(index);
            return;
        }
        let ws = &mut self.slots[index];
        ws.down_off = 0;
        ws.down[..wire.body.len()].copy_from_slice(wire.body);
        ws.down_len = wire.body.len();
        ws.stage = SlotStage::Refusing(wire.body);
        self.flush_down(index);
        if self.slots[index].down_len == 0 {
            self.close_slot(index);
        }
    }

    /// Emits one warn-reject record for the rejected slot: the client address
    /// when readable and the hostname when one was supplied — the approved
    /// hostname, or the requested hostname for a pre-Peer refusal.
    pub(super) fn emit_reject(
        &mut self,
        index: usize,
        reason: RejectReason,
        hostname: Option<ApprovedHostname>,
    ) {
        let secs = self.storage.cache_secs(Instant::now());
        let client = self.slots[index]
            .client
            .as_ref()
            .and_then(|c| c.peer_addr().ok());
        let hostname = hostname.as_ref().map(ApprovedHostname::as_str);
        self.storage
            .logs_mut()
            .reject(secs, reason, client, hostname);
    }

    pub(super) fn reject_hello(&mut self, index: usize, reason: HelloRejectReason) {
        self.slots[index].gate.on_hello_rejected();
        let client = self.slots[index]
            .client
            .as_ref()
            .and_then(|c| c.peer_addr().ok());
        let hostname = self.slots[index].approved;
        self.any_illegal(index, AnyIllegalCause::from_hello_reject(reason));
        let secs = self.storage.cache_secs(Instant::now());
        self.storage.logs_mut().reject(
            secs,
            RejectReason::TlsValidation,
            client,
            hostname.as_ref().map(ApprovedHostname::as_str),
        );
        self.close_slot(index);
    }

    pub(super) fn close_slot(&mut self, index: usize) {
        let now = Instant::now();
        let ws = &mut self.slots[index];
        ws.stage = SlotStage::Closing;
        let slot = ws.handle.take();
        let tunnel = ws.tunnel.take();
        ws.client.take();
        ws.upstream.take();
        let capture = std::mem::take(&mut ws.capture);
        ws.reset();
        self.sync_live_deadline(index);
        self.storage
            .enforcement_mut()
            .note_consumed_capture(capture);
        if let Some(tunnel) = tunnel {
            self.storage.release_tunnel(tunnel);
        } else if let Some(slot) = slot {
            self.storage.release(slot);
        }
        self.note_occupancy(now);
    }
}
