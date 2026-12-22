//! Set of interfaces that describe DID Document (<https://www.w3.org/TR/did-core/>)

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Represents DID Document (<https://www.w3.org/TR/did-core/>)
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DIDDoc {
    /// DID for the given DID Doc
    pub id: String,

    /// DID URLs of verification methods used for key agreement.
    /// See <https://www.w3.org/TR/did-core/#verification-methods>.
    pub key_agreement: Vec<String>,

    /// Returns DID URLs of verification methods used for authentication.
    /// See <https://www.w3.org/TR/did-core/#authentication>
    pub authentication: Vec<String>,

    /// All local verification methods including embedded to
    /// key agreement and authentication sections.
    /// See <https://www.w3.org/TR/did-core/#verification-methods>.
    pub verification_method: Vec<VerificationMethod>,

    /// All services (<https://www.w3.org/TR/did-core/#services>)
    pub service: Vec<Service>,
}

/// Represents verification method record in DID Document
/// (<https://www.w3.org/TR/did-core/#verification-methods>).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct VerificationMethod {
    /// The id of the method, a DID URL.
    pub id: String,
    #[serde(rename = "type")]
    /// The type of the method.
    pub type_: VerificationMethodType,
    /// The DID that controls the method.
    pub controller: String,
    #[serde(flatten)]
    /// The public key, in one of the encodings of `VerificationMaterial`.
    pub verification_material: VerificationMaterial,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
/// The type of a verification method, as the `type` of the DID document entry.
pub enum VerificationMethodType {
    /// `JsonWebKey2020`: the key is a JWK.
    JsonWebKey2020,
    /// `X25519KeyAgreementKey2019`: an X25519 key-agreement key.
    X25519KeyAgreementKey2019,
    /// `Ed25519VerificationKey2018`: an Ed25519 verification key.
    Ed25519VerificationKey2018,
    /// `EcdsaSecp256k1VerificationKey2019`: a secp256k1 verification key.
    EcdsaSecp256k1VerificationKey2019,
    /// `X25519KeyAgreementKey2020`: an X25519 key-agreement key, multibase encoded.
    X25519KeyAgreementKey2020,
    /// `Ed25519VerificationKey2020`: an Ed25519 verification key, multibase encoded.
    Ed25519VerificationKey2020,
    /// A type this library does not know; it cannot be used to pack or unpack.
    Other,
}

/// Represents verification material (<https://www.w3.org/TR/did-core/#verification-material>)
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
pub enum VerificationMaterial {
    #[serde(rename_all = "camelCase")]
    /// The key as a JSON Web Key.
    JWK {
        /// The public key as a JWK object.
        public_key_jwk: Value,
    },

    #[serde(rename_all = "camelCase")]
    /// The key as a multibase string.
    Multibase {
        /// The public key, multibase encoded.
        public_key_multibase: String,
    },

    #[serde(rename_all = "camelCase")]
    /// The key as a base58 string.
    Base58 {
        /// The public key, base58 encoded.
        public_key_base58: String,
    },
}

/// Represents service record in DID Document (<https://www.w3.org/TR/did-core/#services>).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Service {
    /// The id of the service, a DID URL or a fragment of the document.
    pub id: String,

    #[serde(flatten)]
    /// The type of the service and its endpoint.
    pub service_endpoint: ServiceKind,
}

/// Represents additional service properties defined for specific Service type.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "type", content = "serviceEndpoint")]
pub enum ServiceKind {
    /// A DIDComm v2 messaging service.
    DIDCommMessaging {
        #[serde(flatten)]
        /// The endpoint properties.
        value: DIDCommMessagingService,
    },
    /// Any other service type, kept as raw JSON.
    Other {
        #[serde(flatten)]
        /// The raw `serviceEndpoint` value.
        value: Value,
    },
}

/// Properties for DIDCommMessagingService
/// (<https://identity.foundation/didcomm-messaging/spec/#did-document-service-endpoint>).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DIDCommMessagingService {
    /// The URI of the endpoint, or the DID of the mediator to forward through.
    pub uri: String,

    #[serde(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    /// The media types the endpoint accepts, if it names any.
    pub accept: Option<Vec<String>>,

    #[serde(default)]
    /// Keys of the mediators the message passes through on its way to the recipient.
    pub routing_keys: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SERVICE_URI: &str = "https://example.com/path";

    #[test]
    fn parsing_minimal_didcomm_messaging_service_works() {
        let service: DIDCommMessagingService =
            serde_json::from_value(json!({ "uri": SERVICE_URI })).unwrap();

        assert_eq!(service.uri, SERVICE_URI);
        assert!(service.routing_keys.is_empty());
        assert!(service.accept.is_none());
    }
}
