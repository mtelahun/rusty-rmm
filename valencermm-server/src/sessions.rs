//! Live Agent Sessions. Online status lives here, in memory: an Endpoint is Online while it has
//! a registered Session. A newer Session for the same Endpoint replaces and closes the old one.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, Notify};
use tonic::Status;
use uuid::Uuid;
use valencermm_proto::agent::v1::{
    server_message, CheckUpdatesDone, CheckUpdatesRequest, ProcessList, ProcessListRequest,
    ServerMessage,
};
use valencermm_proto::common::v1::ProcessInfo;

pub type Outbound = mpsc::Sender<Result<ServerMessage, Status>>;
type ProcessListReply = oneshot::Sender<Vec<ProcessInfo>>;
type CheckUpdatesReply = oneshot::Sender<bool>;

/// Session timing, sent to Agents in HelloAck where relevant.
#[derive(Clone, Copy, Debug)]
pub struct Settings {
    pub heartbeat_interval: Duration,
    /// A Session with no message for this long is closed and its Endpoint goes Offline.
    pub offline_after: Duration,
    pub sample_interval: Duration,
    pub inventory_interval: Duration,
    /// Minimum gap between `last_seen_at` writes for one Endpoint.
    pub last_seen_write_interval: Duration,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            heartbeat_interval: Duration::from_secs(30),
            offline_after: Duration::from_secs(90),
            sample_interval: Duration::from_secs(30),
            inventory_interval: Duration::from_secs(3600),
            last_seen_write_interval: Duration::from_secs(60),
        }
    }
}

struct Handle {
    id: u64,
    /// The Agent's Hello `protocol_version`.
    protocol_version: u32,
    outbound: Outbound,
    close: Arc<Notify>,
}

#[derive(Default)]
pub struct Sessions {
    live: Mutex<HashMap<Uuid, Handle>>,
    next_id: AtomicU64,
    /// Process-list requests awaiting the Agent's reply, keyed by (Endpoint, request id).
    pending_process_lists: Mutex<HashMap<(Uuid, String), ProcessListReply>>,
    pending_update_checks: Mutex<HashMap<(Uuid, String), CheckUpdatesReply>>,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum LiveError {
    #[error("Endpoint is Offline")]
    Offline,
    #[error("Endpoint did not reply in time")]
    Timeout,
}

/// A waiting request's entry, removed on drop: also when the caller gives up and the request is
/// cancelled before the reply or the timeout.
struct Slot<'a, T> {
    map: &'a Mutex<HashMap<(Uuid, String), T>>,
    key: (Uuid, String),
}

impl<T> Drop for Slot<'_, T> {
    fn drop(&mut self) {
        self.map.lock().unwrap().remove(&self.key);
    }
}

/// A registered Session: `close` fires when it is replaced or disconnected.
pub struct Registration {
    pub id: u64,
    pub close: Arc<Notify>,
}

impl Sessions {
    /// Registers a Session, replacing (and closing) any existing one for the Endpoint.
    pub fn register(
        &self,
        endpoint_id: Uuid,
        outbound: Outbound,
        protocol_version: u32,
    ) -> Registration {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let close = Arc::new(Notify::new());
        let old = self.live.lock().unwrap().insert(
            endpoint_id,
            Handle {
                id,
                protocol_version,
                outbound,
                close: close.clone(),
            },
        );
        if let Some(old) = old {
            // notify_one stores a permit, so the old Session sees it even if not yet waiting.
            old.close.notify_one();
        }
        Registration { id, close }
    }

    /// The live Session's Agent protocol version, if the Endpoint is Online.
    pub fn protocol_version(&self, endpoint_id: Uuid) -> Option<u32> {
        self.live
            .lock()
            .unwrap()
            .get(&endpoint_id)
            .map(|h| h.protocol_version)
    }

    /// The live Session's outbound channel, if the Endpoint is Online.
    pub fn sender(&self, endpoint_id: Uuid) -> Option<Outbound> {
        let live = self.live.lock().unwrap();
        live.get(&endpoint_id).map(|h| h.outbound.clone())
    }

    /// Asks the Endpoint for its process list and waits up to `wait` for the reply.
    /// Nothing is stored.
    pub async fn request_process_list(
        &self,
        endpoint_id: Uuid,
        wait: Duration,
    ) -> Result<Vec<ProcessInfo>, LiveError> {
        let outbound = self.sender(endpoint_id).ok_or(LiveError::Offline)?;
        let request_id = Uuid::now_v7().to_string();
        let key = (endpoint_id, request_id.clone());
        let (tx, rx) = oneshot::channel();
        self.pending_process_lists
            .lock()
            .unwrap()
            .insert(key.clone(), tx);
        let _slot = Slot {
            map: &self.pending_process_lists,
            key,
        };
        let request = ServerMessage {
            message: Some(server_message::Message::ProcessListRequest(
                ProcessListRequest { request_id },
            )),
        };
        match outbound.send(Ok(request)).await {
            Err(_) => Err(LiveError::Offline),
            Ok(()) => match tokio::time::timeout(wait, rx).await {
                Ok(Ok(processes)) => Ok(processes),
                Ok(Err(_)) | Err(_) => Err(LiveError::Timeout),
            },
        }
    }

    /// Delivers an Agent's process list to the request waiting for it, if any.
    /// Keyed by Endpoint too, so one Agent cannot answer another's request.
    pub fn complete_process_list(&self, endpoint_id: Uuid, list: ProcessList) {
        let key = (endpoint_id, list.request_id);
        if let Some(tx) = self.pending_process_lists.lock().unwrap().remove(&key) {
            let _ = tx.send(list.processes);
        }
    }

    /// Asks the Endpoint to refresh its Update metadata and re-check, and waits up to `wait`
    /// for its Done. Returns whether the Agent's check worked; the new list arrives (and is
    /// stored) on the Session before Done. No Command is created.
    pub async fn request_check_updates(
        &self,
        endpoint_id: Uuid,
        wait: Duration,
    ) -> Result<bool, LiveError> {
        let outbound = self.sender(endpoint_id).ok_or(LiveError::Offline)?;
        let request_id = Uuid::now_v7().to_string();
        let key = (endpoint_id, request_id.clone());
        let (tx, rx) = oneshot::channel();
        self.pending_update_checks
            .lock()
            .unwrap()
            .insert(key.clone(), tx);
        let _slot = Slot {
            map: &self.pending_update_checks,
            key,
        };
        let request = ServerMessage {
            message: Some(server_message::Message::CheckUpdatesRequest(
                CheckUpdatesRequest { request_id },
            )),
        };
        match outbound.send(Ok(request)).await {
            Err(_) => Err(LiveError::Offline),
            Ok(()) => match tokio::time::timeout(wait, rx).await {
                Ok(Ok(ok)) => Ok(ok),
                Ok(Err(_)) | Err(_) => Err(LiveError::Timeout),
            },
        }
    }

    /// Delivers an Agent's Done to the check waiting for it, if any.
    pub fn complete_check_updates(&self, endpoint_id: Uuid, done: CheckUpdatesDone) {
        let key = (endpoint_id, done.request_id);
        if let Some(tx) = self.pending_update_checks.lock().unwrap().remove(&key) {
            let _ = tx.send(done.ok);
        }
    }

    /// Removes the Session if it is still the registered one (a replacement may already exist).
    pub fn remove(&self, endpoint_id: Uuid, session_id: u64) {
        let mut live = self.live.lock().unwrap();
        if live.get(&endpoint_id).is_some_and(|h| h.id == session_id) {
            live.remove(&endpoint_id);
        }
    }

    pub fn online_ids(&self) -> Vec<Uuid> {
        self.live.lock().unwrap().keys().copied().collect()
    }

    pub fn is_online(&self, endpoint_id: Uuid) -> bool {
        self.live.lock().unwrap().contains_key(&endpoint_id)
    }

    /// Closes the Endpoint's Session, e.g. when it is Revoked or deleted.
    pub fn disconnect(&self, endpoint_id: Uuid) {
        if let Some(old) = self.live.lock().unwrap().remove(&endpoint_id) {
            old.close.notify_one();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn newest_session_wins_and_old_removal_is_ignored() {
        let sessions = Sessions::default();
        let ep = Uuid::now_v7();
        let (tx1, _rx1) = mpsc::channel(1);
        let (tx2, _rx2) = mpsc::channel(1);
        let first = sessions.register(ep, tx1, 2);
        let second = sessions.register(ep, tx2, 2);

        // The first Session is told to close...
        tokio::time::timeout(Duration::from_secs(1), first.close.notified())
            .await
            .expect("old Session should be closed");
        // ...and its cleanup must not unregister the replacement.
        sessions.remove(ep, first.id);
        assert!(sessions.is_online(ep));

        sessions.remove(ep, second.id);
        assert!(!sessions.is_online(ep));
    }

    #[tokio::test]
    async fn a_cancelled_request_leaves_no_waiting_entry() {
        let sessions = Sessions::default();
        let ep = Uuid::now_v7();
        let (tx, _rx) = mpsc::channel(4);
        let _reg = sessions.register(ep, tx, 2);
        let long = Duration::from_secs(60);
        let short = Duration::from_millis(50);
        // The caller gives up long before the reply or the request's own timeout.
        let _ = tokio::time::timeout(short, sessions.request_process_list(ep, long)).await;
        let _ = tokio::time::timeout(short, sessions.request_check_updates(ep, long)).await;
        assert!(sessions.pending_process_lists.lock().unwrap().is_empty());
        assert!(sessions.pending_update_checks.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn disconnect_closes_and_takes_offline() {
        let sessions = Sessions::default();
        let ep = Uuid::now_v7();
        let (tx, _rx) = mpsc::channel(1);
        let reg = sessions.register(ep, tx, 2);
        sessions.disconnect(ep);
        assert!(!sessions.is_online(ep));
        tokio::time::timeout(Duration::from_secs(1), reg.close.notified())
            .await
            .expect("Session should be closed");
    }
}
