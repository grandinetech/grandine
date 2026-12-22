use std::io::{Read as _, Write as _};

use bls::SignatureBytes;
use enum_iterator::Sequence as _;
use snap::{read::FrameDecoder, write::FrameEncoder};
use ssz::{Offset, Size, SszRead, SszReadDefault, SszSize, SszWrite};
use static_assertions::const_assert_eq;
use types::{
    altair::containers::SignedBeaconBlock as AltairSignedBeaconBlock,
    bellatrix::containers::SignedBlindedBeaconBlock as BellatrixSignedBlindedBeaconBlock,
    capella::containers::SignedBlindedBeaconBlock as CapellaSignedBlindedBeaconBlock,
    combined::SignedBeaconBlock,
    config::Config,
    deneb::containers::SignedBlindedBeaconBlock as DenebSignedBlindedBeaconBlock,
    electra::containers::SignedBlindedBeaconBlock as ElectraSignedBlindedBeaconBlock,
    fulu::containers::SignedBlindedBeaconBlock as FuluSignedBlindedBeaconBlock,
    gloas::containers::SignedBeaconBlock as GloasSignedBeaconBlock,
    heze::containers::SignedBeaconBlock as HezeSignedBeaconBlock,
    izar::containers::SignedBeaconBlock as IzarSignedBeaconBlock,
    nonstandard::Phase,
    phase0::{containers::SignedBeaconBlock as Phase0SignedBeaconBlock, primitives::Slot},
    preset::{Mainnet, Preset},
};
use variant_count::VariantCount;

use crate::{
    error::{ReadError, WriteError},
    record::{Record, RecordKind, TypedRecord},
};

#[derive(Debug, Clone)]
pub struct CompressedSignedBeaconBlock<P: Preset>(pub SignedBeaconBlock<P>);

impl<P: Preset> TypedRecord for CompressedSignedBeaconBlock<P> {
    fn decode(record: &Record, config: &Config) -> Result<Self, ReadError> {
        if record.kind != RecordKind::CompressedSignedBeaconBlock {
            return Err(ReadError::WrongKind {
                expected: RecordKind::CompressedSignedBeaconBlock,
                actual: record.kind,
            });
        }

        let mut decompressed = Vec::new();
        FrameDecoder::new(record.data.as_slice()).read_to_end(&mut decompressed)?;

        SignedBeaconBlock::<P>::from_ssz(config, decompressed)
            .map(Self)
            .map_err(Into::into)
    }

    fn encode(self) -> Result<Record, WriteError> {
        let mut buffer = Vec::new();
        let mut encoder = FrameEncoder::new(&mut buffer);
        let ssz = self.0.to_ssz()?;

        encoder.write_all(&ssz)?;
        drop(encoder);

        Ok(Record {
            kind: RecordKind::CompressedSignedBeaconBlock,
            data: buffer,
        })
    }
}

/// A structure, which handles the block format properly, as defined in Erc
/// spec. Grandine doesn't have corresponding half-blinded block type, thus such
/// type specific to Erc format is necessary.
#[derive(Debug, Clone, VariantCount)]
pub enum ErcBlock<P: Preset> {
    // Pre-Bellatrix don't have execution payload, so no blinded variant
    Phase0(Phase0SignedBeaconBlock<P>),
    Altair(AltairSignedBeaconBlock<P>),

    // From Bellatrix up to Gloas execution payloads are blinded
    Bellatrix(BellatrixSignedBlindedBeaconBlock<P>),
    Capella(CapellaSignedBlindedBeaconBlock<P>),
    Deneb(DenebSignedBlindedBeaconBlock<P>),
    Electra(ElectraSignedBlindedBeaconBlock<P>),
    Fulu(FuluSignedBlindedBeaconBlock<P>),

    // Starting from Gloas, execution payloads are no longer stored in blocks
    Gloas(GloasSignedBeaconBlock<P>),
    Heze(HezeSignedBeaconBlock<P>),
    Izar(IzarSignedBeaconBlock<P>),
}

// This assertion will become incorrect if later phases don't modify `SignedBeaconBlock`.
const_assert_eq!(ErcBlock::<Mainnet>::VARIANT_COUNT, Phase::CARDINALITY,);

impl<P: Preset> ErcBlock<P> {
    pub fn slot(&self) -> Slot {
        match self {
            Self::Phase0(block) => block.message.slot,
            Self::Altair(block) => block.message.slot,
            Self::Bellatrix(block) => block.message.slot,
            Self::Capella(block) => block.message.slot,
            Self::Deneb(block) => block.message.slot,
            Self::Electra(block) => block.message.slot,
            Self::Fulu(block) => block.message.slot,
            Self::Gloas(block) => block.message.slot,
            Self::Heze(block) => block.message.slot,
            Self::Izar(block) => block.message.slot,
        }
    }
}

impl<P: Preset> SszSize for ErcBlock<P> {
    // The const parameter should be `Self::VARIANT_COUNT`, but `Self` refers to a generic type.
    // Type parameters cannot be used in `const` contexts until `generic_const_exprs` is stable.
    const SIZE: Size = Size::for_untagged_union::<{ Phase::CARDINALITY }>([
        Phase0SignedBeaconBlock::<P>::SIZE,
        AltairSignedBeaconBlock::<P>::SIZE,
        BellatrixSignedBlindedBeaconBlock::<P>::SIZE,
        CapellaSignedBlindedBeaconBlock::<P>::SIZE,
        DenebSignedBlindedBeaconBlock::<P>::SIZE,
        ElectraSignedBlindedBeaconBlock::<P>::SIZE,
        FuluSignedBlindedBeaconBlock::<P>::SIZE,
        GloasSignedBeaconBlock::<P>::SIZE,
        HezeSignedBeaconBlock::<P>::SIZE,
        IzarSignedBeaconBlock::<P>::SIZE,
    ]);
}

impl<P: Preset> SszRead<Config> for ErcBlock<P> {
    fn from_ssz_unchecked(config: &Config, bytes: &[u8]) -> Result<Self, ssz::ReadError> {
        // There are 2 fixed parts before `block.message.slot`:
        // - The offset of `block.message`.
        // - The contents of `block.signature`.
        let slot_start = Offset::SIZE
            .get()
            .saturating_add(SignatureBytes::SIZE.get());

        let slot_end = slot_start.saturating_add(Slot::SIZE.get());
        let slot_bytes = ssz::subslice(bytes, slot_start..slot_end)?;
        let slot = Slot::from_ssz_default(slot_bytes)?;
        let phase = config.phase_at_slot::<P>(slot);

        let block = match phase {
            Phase::Phase0 => Self::Phase0(SszReadDefault::from_ssz_default(bytes)?),
            Phase::Altair => Self::Altair(SszReadDefault::from_ssz_default(bytes)?),
            Phase::Bellatrix => Self::Bellatrix(SszReadDefault::from_ssz_default(bytes)?),
            Phase::Capella => Self::Capella(SszReadDefault::from_ssz_default(bytes)?),
            Phase::Deneb => Self::Deneb(SszReadDefault::from_ssz_default(bytes)?),
            Phase::Electra => Self::Electra(SszReadDefault::from_ssz_default(bytes)?),
            Phase::Fulu => Self::Fulu(SszReadDefault::from_ssz_default(bytes)?),
            Phase::Gloas => Self::Gloas(SszReadDefault::from_ssz_default(bytes)?),
            Phase::Heze => Self::Heze(SszReadDefault::from_ssz_default(bytes)?),
            Phase::Izar => Self::Izar(SszReadDefault::from_ssz_default(bytes)?),
        };

        assert_eq!(slot, block.slot());

        Ok(block)
    }
}

impl<P: Preset> SszWrite for ErcBlock<P> {
    fn write_variable(&self, bytes: &mut Vec<u8>) -> Result<(), ssz::WriteError> {
        match self {
            Self::Phase0(block) => block.write_variable(bytes),
            Self::Altair(block) => block.write_variable(bytes),
            Self::Bellatrix(block) => block.write_variable(bytes),
            Self::Capella(block) => block.write_variable(bytes),
            Self::Deneb(block) => block.write_variable(bytes),
            Self::Electra(block) => block.write_variable(bytes),
            Self::Fulu(block) => block.write_variable(bytes),
            Self::Gloas(block) => block.write_variable(bytes),
            Self::Heze(block) => block.write_variable(bytes),
            Self::Izar(block) => block.write_variable(bytes),
        }
    }
}

#[derive(Debug, Clone)]
pub struct CompressedSignedBlindedBeaconBlock<P: Preset>(pub ErcBlock<P>);

impl<P: Preset> TypedRecord for CompressedSignedBlindedBeaconBlock<P> {
    fn decode(record: &Record, config: &Config) -> Result<Self, ReadError> {
        if record.kind != RecordKind::CompressedSignedBlindedBeaconBlock {
            return Err(ReadError::WrongKind {
                expected: RecordKind::CompressedSignedBlindedBeaconBlock,
                actual: record.kind,
            });
        }

        let mut decompressed = Vec::new();
        FrameDecoder::new(record.data.as_slice()).read_to_end(&mut decompressed)?;

        ErcBlock::<P>::from_ssz(config, decompressed)
            .map(Self)
            .map_err(Into::into)
    }

    fn encode(self) -> Result<Record, WriteError> {
        let mut buffer = Vec::new();
        let mut encoder = FrameEncoder::new(&mut buffer);
        let ssz = self.0.to_ssz()?;

        encoder.write_all(&ssz)?;
        drop(encoder);

        Ok(Record {
            kind: RecordKind::CompressedSignedBlindedBeaconBlock,
            data: buffer,
        })
    }
}
