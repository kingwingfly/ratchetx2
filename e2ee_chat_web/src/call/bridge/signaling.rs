//! ICE server configuration, SDP offer/answer/rollback, ICE candidate ingestion, DataChannel
//! control bytes, and ICE restart/rollback recovery on [`super::CallBridge`].

use super::CallBridge;
#[cfg(target_arch = "wasm32")]
use super::JsCallController;
use super::types::OfferOutcome;
#[cfg(target_arch = "wasm32")]
use crate::util::js_error;
#[cfg(target_arch = "wasm32")]
use wasm_bindgen_futures::JsFuture;

impl CallBridge {
    /// Refresh `RTCPeerConnection` ICE servers via `setConfiguration`, preserving
    /// `iceTransportPolicy` (`"relay"` when `relay_only == true`) and legacy encoded-stream mode.
    pub fn update_ice_servers(
        &self,
        ice_servers_json: &str,
        relay_only: bool,
    ) -> Result<(), String> {
        #[cfg(target_arch = "wasm32")]
        {
            self.with_controller(|c| c.update_ice_servers(ice_servers_json, relay_only))?
                .map_err(js_error)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                mock.updated_ice_servers
                    .borrow_mut()
                    .push((ice_servers_json.to_string(), relay_only));
                return mock.update_ice_servers_result.borrow().clone();
            }
            let _ = (ice_servers_json, relay_only);
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Create an SDP offer and set it as local description, distinguishing a clean polite-glare
    /// supersession ([`OfferOutcome::Superseded`]) from a real WebRTC failure (`P2 #5`).
    ///
    /// Pass `create_control_channel == true` **only** for the initial Initiator offer so the
    /// Responder never creates a duplicate `"e2ee-call-ctrl"` DataChannel during renegotiation or
    /// ICE restart.
    pub async fn create_offer_checked(
        &self,
        ice_restart: bool,
        create_control_channel: bool,
    ) -> Result<OfferOutcome, String> {
        #[cfg(target_arch = "wasm32")]
        {
            let promise =
                self.with_controller(|c| c.create_offer(ice_restart, create_control_channel))?;
            let value = JsFuture::from(promise).await.map_err(js_error)?;
            let sdp = value
                .as_string()
                .ok_or_else(|| "createOffer returned non-string SDP".to_string())?;
            if sdp.is_empty() {
                Ok(OfferOutcome::Superseded)
            } else {
                Ok(OfferOutcome::Created(sdp))
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                mock.offers_created
                    .borrow_mut()
                    .push((ice_restart, create_control_channel));
                let gate = mock.create_offer_gate.borrow_mut().take();
                let res = if let Some(rx) = gate {
                    rx.await
                        .unwrap_or_else(|_| Err("mock create_offer gate dropped".to_string()))
                } else {
                    mock.offer_result.borrow().clone()
                };
                return res.map(|sdp| {
                    if sdp.is_empty() {
                        OfferOutcome::Superseded
                    } else {
                        OfferOutcome::Created(sdp)
                    }
                });
            }
            let _ = (ice_restart, create_control_channel);
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Create an SDP offer and set it as local description.
    ///
    /// Pass `create_control_channel == true` **only** for the initial Initiator offer so the
    /// Responder never creates a duplicate `"e2ee-call-ctrl"` DataChannel during renegotiation or
    /// ICE restart.
    pub async fn create_offer(
        &self,
        ice_restart: bool,
        create_control_channel: bool,
    ) -> Result<String, String> {
        match self
            .create_offer_checked(ice_restart, create_control_channel)
            .await?
        {
            OfferOutcome::Created(sdp) => Ok(sdp),
            OfferOutcome::Superseded => Err("local offer superseded by remote negotiation".into()),
        }
    }

    /// Roll back an unsent/failed local SDP offer (`have-local-offer` -> `stable`) and clean up
    /// any newly orphaned unassociated video transceivers so subsequent renegotiations and ICE
    /// restarts are never stranded.
    pub async fn rollback_local_offer(&self) -> Result<(), String> {
        #[cfg(target_arch = "wasm32")]
        {
            let promise = self.with_controller(JsCallController::rollback_local_offer)?;
            JsFuture::from(promise).await.map_err(js_error)?;
            Ok(())
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                mock.rollback_local_offer_calls
                    .set(mock.rollback_local_offer_calls.get() + 1);
                return mock.rollback_local_offer_result.borrow().clone();
            }
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Apply a remote SDP offer, attach inbound E2EE transforms, flush queued ICE candidates, and
    /// return the local SDP answer.
    pub async fn handle_offer_and_create_answer(&self, sdp: &str) -> Result<String, String> {
        self.handle_offer_and_create_answer_with_glare(sdp, false)
            .await
    }

    /// Apply a remote SDP offer with optional polite rollback on glare (`have-local-offer`), attach
    /// inbound E2EE transforms, flush queued ICE candidates, and return the local SDP answer.
    pub async fn handle_offer_and_create_answer_with_glare(
        &self,
        sdp: &str,
        polite: bool,
    ) -> Result<String, String> {
        #[cfg(target_arch = "wasm32")]
        {
            let promise =
                self.with_controller(|c| c.handle_offer_and_create_answer(sdp, polite))?;
            let value = JsFuture::from(promise).await.map_err(js_error)?;
            value
                .as_string()
                .ok_or_else(|| "createAnswer returned non-string SDP".to_string())
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                mock.glare_offers_handled
                    .borrow_mut()
                    .push((sdp.to_string(), polite));
                return mock.answer_result.borrow().clone();
            }
            let _ = (sdp, polite);
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Apply a remote SDP answer, attach inbound E2EE transforms, and flush queued ICE candidates.
    pub async fn handle_answer(&self, sdp: &str) -> Result<(), String> {
        #[cfg(target_arch = "wasm32")]
        {
            let promise = self.with_controller(|c| c.handle_answer(sdp))?;
            JsFuture::from(promise).await.map_err(js_error)?;
            Ok(())
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                mock.handle_answer_calls.borrow_mut().push(sdp.to_string());
                return mock.handle_answer_result.borrow().clone();
            }
            let _ = sdp;
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Add a remote trickle ICE candidate (buffering until `setRemoteDescription` completes).
    pub async fn add_ice_candidate(
        &self,
        candidate: &str,
        sdp_mid: Option<&str>,
        sdp_mline_index: Option<u32>,
    ) -> Result<(), String> {
        self.add_ice_candidate_with_ufrag(candidate, sdp_mid, sdp_mline_index, None)
            .await
    }

    /// Add a remote trickle ICE candidate with optional `usernameFragment` generation tagging
    /// (`P2.7`), buffering cleanly until `setRemoteDescription` completes.
    pub async fn add_ice_candidate_with_ufrag(
        &self,
        candidate: &str,
        sdp_mid: Option<&str>,
        sdp_mline_index: Option<u32>,
        username_fragment: Option<&str>,
    ) -> Result<(), String> {
        #[cfg(target_arch = "wasm32")]
        {
            let promise = self.with_controller(|c| {
                c.add_ice_candidate(candidate, sdp_mid, sdp_mline_index, username_fragment)
            })?;
            JsFuture::from(promise).await.map_err(js_error)?;
            Ok(())
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                mock.added_ice_candidates.borrow_mut().push((
                    candidate.to_string(),
                    sdp_mid.map(str::to_string),
                    sdp_mline_index,
                    username_fragment.map(str::to_string),
                ));
                return Ok(());
            }
            let _ = (candidate, sdp_mid, sdp_mline_index, username_fragment);
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Send an encrypted binary control message over the ordered `"e2ee-call-ctrl"` DataChannel.
    pub fn send_control_bytes(&self, bytes: &[u8]) -> Result<(), String> {
        #[cfg(target_arch = "wasm32")]
        {
            self.with_controller(|c| c.send_control_bytes(bytes))?
                .map_err(js_error)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                if mock.send_control_ok.get() {
                    mock.control_frames_sent.borrow_mut().push(bytes.to_vec());
                    return Ok(());
                }
                return Err("mock control data channel closed".to_string());
            }
            let _ = bytes;
            Err("WebRTC call bridge is only available on wasm32.".to_string())
        }
    }

    /// Whether the underlying `RTCPeerConnection` is currently `disconnected`/`failed` with
    /// `signalingState === "stable"` and eligible for an ICE restart offer.
    pub fn needs_ice_restart(&self) -> bool {
        self.needs_ice_restart_with_options(false)
    }

    /// Whether the underlying `RTCPeerConnection` is currently `disconnected`/`failed` and
    /// eligible for an ICE restart offer. When `allow_supersede_offer` is `true`, also permits
    /// superseding an unanswered local offer in `have-local-offer`.
    pub fn needs_ice_restart_with_options(&self, allow_supersede_offer: bool) -> bool {
        #[cfg(target_arch = "wasm32")]
        {
            self.with_controller(|c| c.needs_ice_restart(allow_supersede_offer))
                .unwrap_or(false)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                mock.needs_ice_restart_calls
                    .borrow_mut()
                    .push(allow_supersede_offer);
                return if allow_supersede_offer {
                    mock.needs_ice_restart.get() || mock.needs_ice_restart_supersede.get()
                } else {
                    mock.needs_ice_restart.get()
                };
            }
            let _ = allow_supersede_offer;
            false
        }
    }

    /// After polite SDP rollback, ensure any active local camera or screen-share track is still
    /// attached to a sending video transceiver; returns `Ok(true)` if a follow-up renegotiation
    /// offer is needed once signaling is `stable`.
    pub async fn recover_rolled_back_video(&self) -> Result<bool, String> {
        #[cfg(target_arch = "wasm32")]
        {
            let promise = self.with_controller(JsCallController::recover_rolled_back_video)?;
            let value = JsFuture::from(promise).await.map_err(js_error)?;
            value
                .as_bool()
                .ok_or_else(|| "recoverRolledBackVideo returned non-boolean result".to_string())
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            #[cfg(test)]
            if let Some(ref mock) = self.test_mock {
                mock.recover_rolled_back_video_calls
                    .set(mock.recover_rolled_back_video_calls.get() + 1);
                return Ok(mock.recover_rolled_back_video_result.get());
            }
            Ok(false)
        }
    }
}
