use core::ops::{Deref, DerefMut};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use ssz::{
    H256, ProgressiveList, ReadError, Size, SszHash, SszRead, SszSize, SszWrite, U1, WriteError,
    read_list, write_list,
};
use try_from_iterator::TryFromIterator as _;

use crate::{
    collections::Builders,
    gloas::containers::Builder as GloasBuilder,
    izar::{
        containers::Builder,
        validator_list::{padded_pubkey, truncated_pubkey},
    },
};

impl From<&GloasBuilder> for Builder {
    fn from(builder: &GloasBuilder) -> Self {
        Self {
            pubkey: truncated_pubkey(&builder.pubkey),
            version: builder.version,
            execution_address: builder.execution_address,
            balance: builder.balance,
            deposit_epoch: builder.deposit_epoch,
            withdrawable_epoch: builder.withdrawable_epoch,
        }
    }
}

impl From<Builder> for GloasBuilder {
    fn from(builder: Builder) -> Self {
        Self {
            pubkey: padded_pubkey(builder.pubkey),
            version: builder.version,
            execution_address: builder.execution_address,
            balance: builder.balance,
            deposit_epoch: builder.deposit_epoch,
            withdrawable_epoch: builder.withdrawable_epoch,
        }
    }
}

/// The PQ `builders` list.
///
/// Builders are kept as Gloas `Builder`s with padded public keys so that code shared with Gloas
/// works unchanged. The list is serialized and hashed as PQ `Builder`s, without caching.
#[derive(Clone, PartialEq, Eq, Default, Debug)]
pub struct IzarBuilders(pub(crate) Builders);

impl Deref for IzarBuilders {
    type Target = Builders;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for IzarBuilders {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

/// From builders whose public keys are already padded.
impl From<Builders> for IzarBuilders {
    fn from(builders: Builders) -> Self {
        Self(builders)
    }
}

impl IzarBuilders {
    fn to_izar(&self) -> Vec<Builder> {
        self.0.into_iter().map(Builder::from).collect()
    }

    fn from_izar(builders: impl IntoIterator<Item = Builder>) -> Self {
        Self(
            Builders::try_from_iter(builders.into_iter().map(GloasBuilder::from))
                .expect("progressive lists are unbounded in practice"),
        )
    }
}

impl Serialize for IzarBuilders {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_izar().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for IzarBuilders {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Vec::<Builder>::deserialize(deserializer).map(Self::from_izar)
    }
}

impl SszSize for IzarBuilders {
    const SIZE: Size = Size::Variable { minimum_size: 0 };
}

impl SszWrite for IzarBuilders {
    fn write_variable(&self, bytes: &mut Vec<u8>) -> Result<(), WriteError> {
        write_list(bytes, self.to_izar())
    }
}

impl<C> SszRead<C> for IzarBuilders {
    fn from_ssz_unchecked(context: &C, bytes: &[u8]) -> Result<Self, ReadError> {
        let builders: Vec<Builder> = read_list(usize::MAX, context, bytes)?;
        Ok(Self::from_izar(builders))
    }
}

impl SszHash for IzarBuilders {
    type PackingFactor = U1;

    fn hash_tree_root(&self) -> H256 {
        ProgressiveList::<Builder>::try_from_iter(self.to_izar())
            .expect("progressive lists are unbounded in practice")
            .hash_tree_root()
    }
}
