mod forward;
pub mod tree;
pub mod wrap;

use std::collections::HashMap;

use serde_json::{json, Value};
use uuid::Uuid;

use crate::{
    algorithms::AnonCryptAlg,
    did::{DIDCommMessagingService, DIDResolver, Service, ServiceKind},
    error::{err_msg, ErrorKind, Result, ResultContext, ResultExt},
    message::anoncrypt,
    utils::did::{did_or_url, is_did},
    Attachment, AttachmentData, Message,
};

pub use self::forward::{NextDestination, ParsedForward, ParsedForwardMulti};

pub(crate) const FORWARD_MSG_TYPE: &str = "https://didcomm.org/routing/2.0/forward";
pub(crate) const FORWARD_MULTI_MSG_TYPE: &str = "https://didcomm.org/routing-multi/1.0/forward";

pub(crate) const DIDCOMM_V2_PROFILE: &str = "didcomm/v2";

pub(crate) async fn find_did_comm_service<'dr>(
    did: &str,
    service_id: Option<&str>,
    did_resolver: &'dr (dyn DIDResolver + 'dr),
) -> Result<Option<(String, DIDCommMessagingService)>> {
    let did_doc = did_resolver
        .resolve(did)
        .await
        .context("Unable resolve DID")?
        .ok_or_else(|| err_msg(ErrorKind::DIDNotResolved, "DID not found"))?;

    match service_id {
        Some(service_id) => {
            let service: &Service = did_doc
                .service
                .iter()
                .find(|&service| service.id == service_id)
                .ok_or_else(|| {
                    err_msg(
                        ErrorKind::IllegalArgument,
                        "Service with the specified ID not found",
                    )
                })?;

            match service.service_endpoint {
                ServiceKind::DIDCommMessaging { ref value } => match value.accept.as_ref() {
                    Some(accept) => {
                        if accept.is_empty() || accept.contains(&DIDCOMM_V2_PROFILE.into()) {
                            Ok(Some((service.id.clone(), value.clone())))
                        } else {
                            Err(err_msg(
                                ErrorKind::IllegalArgument,
                                "Service with the specified ID does not accept didcomm/v2 profile",
                            ))
                        }
                    }
                    None => Ok(Some((service.id.clone(), value.clone()))),
                },
                _ => Err(err_msg(
                    ErrorKind::IllegalArgument,
                    "Service with the specified ID is not of DIDCommMessaging type",
                )),
            }
        }

        None => Ok(did_doc
            .service
            .iter()
            .find_map(|service| match service.service_endpoint {
                ServiceKind::DIDCommMessaging { ref value } => match value.accept.as_ref() {
                    Some(accept) => {
                        if accept.is_empty() || accept.contains(&DIDCOMM_V2_PROFILE.into()) {
                            Some((service.id.clone(), value.clone()))
                        } else {
                            None
                        }
                    }
                    None => Some((service.id.clone(), value.clone())),
                },
                _ => None,
            })),
    }
}

pub(crate) async fn resolve_did_comm_services_chain<'dr>(
    to: &str,
    service_id: Option<&str>,
    did_resolver: &'dr (dyn DIDResolver + 'dr),
) -> Result<Vec<(String, DIDCommMessagingService)>> {
    let (to_did, _) = did_or_url(to);

    let Some(mut service) = find_did_comm_service(to_did, service_id, did_resolver).await? else {
        return Ok(vec![]);
    };

    let mut services = vec![service.clone()];
    let mut service_endpoint = &service.1.uri;

    while is_did(service_endpoint) {
        // Alternative endpoints recursion is not supported
        // (because it should not be used according to the specification)
        if services.len() > 1 {
            return Err(err_msg(
                ErrorKind::InvalidState,
                "DID doc defines alternative endpoints recursively",
            ));
        }

        service = find_did_comm_service(service_endpoint, None, did_resolver)
            .await?
            .ok_or_else(|| {
                err_msg(
                    ErrorKind::InvalidState,
                    "Referenced mediator does not provide any DIDCommMessaging services",
                )
            })?;

        services.insert(0, service.clone());
        service_endpoint = &service.1.uri;
    }

    Ok(services)
}

fn generate_message_id() -> String {
    Uuid::new_v4().to_string()
}

pub(crate) fn build_forward_message(
    forwarded_msg: &str,
    next: &str,
    headers: Option<&HashMap<String, Value>>,
) -> Result<(String, String)> {
    let body = json!({ "next": next });

    // Parsed only to be serialized again together with the rest of the Forward message.
    let attachment = Attachment::json(
        serde_json::from_str(forwarded_msg)
            .kind(ErrorKind::Malformed, "Unable deserialize forwarded message")?,
    )
    .finalize();

    let message_id = generate_message_id();
    let mut msg_builder = Message::build(message_id.clone(), FORWARD_MSG_TYPE.to_owned(), body);

    if let Some(headers) = headers {
        for (name, value) in headers {
            msg_builder = msg_builder.header(name.to_owned(), value.to_owned());
        }
    }

    let msg = msg_builder.attachment(attachment).finalize();

    let msg_str = serde_json::to_string(&msg)
        .kind(ErrorKind::InvalidState, "Unable serialize forward message")?;
    Ok((msg_str, message_id))
}

/// Builds a routing-multi forward message with multiple destinations and attachments.
///
/// # Parameters
/// - `next_destinations` - List of NextDestination objects, each specifying recipient DIDs
///   and the attachment ID containing the message for those recipients
/// - `encrypted_attachments` - Map from attachment_id to encrypted message content
/// - `headers` - Optional headers to include in the forward message
///
/// # Returns
/// Tuple of (serialized forward message, message ID)
pub(crate) fn build_forward_message_multi(
    next_destinations: Vec<NextDestination>,
    encrypted_attachments: HashMap<String, String>,
    headers: Option<&HashMap<String, Value>>,
) -> Result<(String, String)> {
    let body = json!({ "next": next_destinations });

    let message_id = generate_message_id();
    let mut msg_builder =
        Message::build(message_id.clone(), FORWARD_MULTI_MSG_TYPE.to_owned(), body);

    if let Some(headers) = headers {
        for (name, value) in headers {
            msg_builder = msg_builder.header(name.to_owned(), value.to_owned());
        }
    }

    for (attachment_id, encrypted_msg) in encrypted_attachments {
        let attachment = Attachment::json(
            serde_json::from_str(&encrypted_msg)
                .kind(ErrorKind::Malformed, "Unable deserialize encrypted message")?,
        )
        .id(attachment_id)
        .finalize();

        msg_builder = msg_builder.attachment(attachment);
    }

    let msg = msg_builder.finalize();

    let msg_str = serde_json::to_string(&msg).kind(
        ErrorKind::InvalidState,
        "Unable serialize routing-multi forward message",
    )?;
    Ok((msg_str, message_id))
}

/// Tries to parse plaintext message into `ParsedForward` structure if the message is Forward.
/// (<https://identity.foundation/didcomm-messaging/spec/#messages>)
///
/// # Parameters
/// - `msg` plaintext message to try to parse into `ParsedForward` structure
///
/// # Returns
/// `Some` with `ParsedForward` structure if `msg` is Forward message, otherwise `None`.
pub fn try_parse_forward(msg: &Message) -> Option<ParsedForward<'_>> {
    if msg.type_ != FORWARD_MSG_TYPE {
        return None;
    }

    let next = match msg.body {
        Value::Object(ref body) => match body.get("next") {
            Some(Value::String(next)) => Some(next),
            _ => None,
        },
        _ => None,
    };

    next?;

    let next = next.unwrap();

    let json_attachment_data = match msg.attachments {
        Some(ref attachments) => match &attachments[..] {
            [attachment, ..] => match &attachment.data {
                AttachmentData::Json { ref value } => Some(value),
                _ => None,
            },
            _ => None,
        },
        None => None,
    };

    json_attachment_data?;

    let forwarded_msg = &json_attachment_data.unwrap().json;

    Some(ParsedForward {
        msg,
        next: next.clone(),
        forwarded_msg: forwarded_msg.clone(),
    })
}

/// Tries to parse plaintext message into `ParsedForwardMulti` structure if the message is routing-multi Forward.
///
/// # Parameters
/// - `msg` plaintext message to try to parse into `ParsedForwardMulti` structure
///
/// # Returns
/// `Some` with `ParsedForwardMulti` structure if `msg` is routing-multi forward message, otherwise `None`.
pub fn try_parse_forward_multi(msg: &Message) -> Option<ParsedForwardMulti<'_>> {
    if msg.type_ != FORWARD_MULTI_MSG_TYPE {
        return None;
    }

    let next = match msg.body {
        Value::Object(ref body) => match body.get("next") {
            Some(Value::Array(next_array)) => {
                serde_json::from_value::<Vec<NextDestination>>(Value::Array(next_array.clone()))
                    .ok()
            }
            _ => None,
        },
        _ => None,
    }?;

    Some(ParsedForwardMulti { msg, next })
}

/// Wraps an anoncrypt or authcrypt message into a Forward onion (nested Forward messages).
/// <https://identity.foundation/didcomm-messaging/spec/#messages>
///
/// # Parameters
/// - `msg` Anoncrypt or authcrypt message to wrap into Forward onion.
/// - `headers` (optional) Additional headers to each Forward message of the onion.
/// - `to` Recipient (a key identifier or DID) of the message being wrapped into Forward onion.
/// - `routing_keys` Routing keys (each one is a key identifier or DID) to use for encryption of
/// Forward messages in the onion. The keys must be ordered along the route (so in the opposite
/// direction to the wrapping steps).
/// - `enc_alg_anon` Algorithm to use for wrapping into each Forward message of the onion.
/// - `did_resolver` instance of `DIDResolver` to resolve DIDs.
///
/// # Returns
/// `Result` with the message wrapped into Forward onion and the IDs of the Forward messages
/// of the onion, the outermost (the one the first routing key opens) first, or `Error`.
///
/// # Errors
/// - `IllegalArgument` `routing_keys` is empty.
/// - `Malformed` The message to wrap is malformed.
/// - `DIDNotResolved` Issuer DID not found.
/// - `DIDUrlNotFound` Issuer authentication verification method is not found.
/// - `Unsupported` Used crypto or method is unsupported.
/// - `InvalidState` Indicates a library error.
pub async fn wrap_in_forward<'dr>(
    msg: &str,
    headers: Option<&HashMap<String, Value>>,
    to: &str,
    routing_keys: &[String],
    enc_alg_anon: &AnonCryptAlg,
    did_resolver: &'dr (dyn DIDResolver + 'dr),
) -> Result<(String, Vec<String>)> {
    if routing_keys.is_empty() {
        Err(err_msg(
            ErrorKind::IllegalArgument,
            "`routing_keys` must contain at least one key",
        ))?;
    }

    let mut tos = routing_keys.to_owned();

    let mut nexts = tos.clone();
    nexts.remove(0);
    nexts.push(to.to_owned());

    tos.reverse();
    nexts.reverse();

    let mut msg = msg.to_owned();
    let mut message_ids = Vec::new();

    for (to_, next_) in tos.iter().zip(nexts.iter()) {
        let (fwd_msg, fwd_id) = build_forward_message(&msg, next_, headers)?;
        message_ids.push(fwd_id);
        msg = anoncrypt(
            &[to_.as_str()],
            did_resolver,
            fwd_msg.as_bytes(),
            enc_alg_anon,
        )
        .await?
        .0;
    }

    // The loop built the innermost Forward first.
    message_ids.reverse();

    Ok((msg, message_ids))
}
