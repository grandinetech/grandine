use crate::{
    combined::UnblindError,
    heze::containers::SignedBlindedExecutionPayloadEnvelope as HezeSignedBlindedExecutionPayloadEnvelope,
    izar::containers::{SignedBlindedExecutionPayloadEnvelope, SignedExecutionPayloadEnvelope},
    nonstandard::ExecutionPayloadBody,
    preset::Preset,
};

impl<P: Preset> SignedBlindedExecutionPayloadEnvelope<P> {
    pub fn unblind(
        self,
        payload_body: ExecutionPayloadBody<P>,
    ) -> Result<SignedExecutionPayloadEnvelope<P>, UnblindError> {
        let Self { message, signature } = self;

        let heze_envelope = HezeSignedBlindedExecutionPayloadEnvelope {
            message,
            ..HezeSignedBlindedExecutionPayloadEnvelope::default()
        };

        let message = heze_envelope.unblind(payload_body)?.message;

        Ok(SignedExecutionPayloadEnvelope { message, signature })
    }
}

impl<P: Preset> From<SignedExecutionPayloadEnvelope<P>>
    for SignedBlindedExecutionPayloadEnvelope<P>
{
    fn from(value: SignedExecutionPayloadEnvelope<P>) -> Self {
        Self {
            signature: value.signature,
            message: value.message.into(),
        }
    }
}
