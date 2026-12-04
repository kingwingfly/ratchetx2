//! Message keys skipped over while receiving, indexed by `(epoch_id, message_number)` and kept
//! to decrypt delayed messages if they arrive late.

use std::collections::{BTreeMap, VecDeque};

use ratchetx2::{EpochId, HeaderKey, MessageKey, SkippedChainKeys};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::{MAX_SKIP, MAX_SKIPPED_CHAINS};
#[cfg(any(feature = "serde", feature = "prost"))]
use crate::error::{ErrorKind, Result};

/// Maximum skipped chain count as `u32`, matching [`SkippedChain::age`].
const MAX_SKIPPED_CHAINS_U32: u32 = MAX_SKIPPED_CHAINS as u32;
const _: () = assert!(MAX_SKIPPED_CHAINS <= u32::MAX as usize);

/// Maximum number of disjoint evicted message-number intervals tracked per epoch.
pub(super) const MAX_EVICTED_RANGES: usize = 128;

/// Bounded tracker of `u32` message numbers whose skipped keys were evicted on an epoch, so late
/// arrivals are reported as [`ErrorKind::EvictedMessage`] instead of
/// [`ErrorKind::DuplicateMessage`].
#[derive(Default, Clone, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(try_from = "EvictedSetUnchecked")
)]
pub(super) struct EvictedSet {
    /// Sorted, disjoint, coalesced inclusive intervals `(start, end)` of evicted message numbers.
    ranges: Vec<(u32, u32)>,
    /// Watermark below which any missing message number is conservatively treated as evicted
    /// (used only if more than [`MAX_EVICTED_RANGES`] disjoint eviction bursts occur on one epoch).
    collapsed_below: u32,
}

impl Zeroize for EvictedSet {
    fn zeroize(&mut self) {
        self.clear();
    }
}

impl EvictedSet {
    /// Clear all recorded evicted message numbers.
    pub(super) fn clear(&mut self) {
        self.ranges.clear();
        self.collapsed_below = 0;
    }

    /// Record that `message_number` had its skipped key evicted.
    pub(super) fn insert(&mut self, message_number: u32) {
        if message_number < self.collapsed_below {
            return;
        }
        // Fast path: most evictions arrive in strictly increasing order (`pop_first`).
        if let Some(last) = self.ranges.last_mut() {
            if message_number <= last.1 && message_number >= last.0 {
                return;
            }
            if last.1.checked_add(1) == Some(message_number) {
                last.1 = message_number;
                return;
            }
            if message_number > last.1 {
                self.ranges.push((message_number, message_number));
                self.enforce_bound();
                return;
            }
        }
        self.ranges.push((message_number, message_number));
        self.normalize();
        self.enforce_bound();
    }

    /// Merge all evicted numbers from `other` into `self`.
    pub(super) fn merge_from(&mut self, other: &Self) {
        if other.is_empty() {
            return;
        }
        self.collapsed_below = self.collapsed_below.max(other.collapsed_below);
        self.ranges.extend_from_slice(&other.ranges);
        self.normalize();
        self.enforce_bound();
    }

    /// Whether `message_number` was evicted (or falls under the collapsed watermark).
    pub(super) fn contains(&self, message_number: u32) -> bool {
        if message_number < self.collapsed_below {
            return true;
        }
        self.ranges
            .binary_search_by(|&(start, end)| {
                if message_number < start {
                    std::cmp::Ordering::Greater
                } else if message_number > end {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .is_ok()
    }

    fn normalize(&mut self) {
        self.ranges.sort_unstable();
        let mut merged: Vec<(u32, u32)> = Vec::with_capacity(self.ranges.len());
        for (start, end) in self.ranges.drain(..) {
            if end < self.collapsed_below {
                continue;
            }
            let start = start.max(self.collapsed_below);
            if let Some(last) = merged.last_mut()
                && start <= last.1.saturating_add(1)
            {
                last.1 = last.1.max(end);
            } else {
                merged.push((start, end));
            }
        }
        self.ranges = merged;
    }

    fn enforce_bound(&mut self) {
        while self.ranges.len() > MAX_EVICTED_RANGES {
            let (_start, end) = self.ranges.remove(0);
            self.collapsed_below = self.collapsed_below.max(end.saturating_add(1));
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.collapsed_below == 0 && self.ranges.is_empty()
    }

    #[cfg(any(feature = "serde", feature = "prost"))]
    pub(super) fn validate(&self, exclusive_upper_bound: Option<u32>) -> Result<()> {
        if self.ranges.len() > MAX_EVICTED_RANGES {
            return Err(ErrorKind::MalformedState.into());
        }
        if let Some(bound) = exclusive_upper_bound
            && self.collapsed_below > bound
        {
            return Err(ErrorKind::MalformedState.into());
        }
        let mut prev_end: Option<u32> = None;
        for &(start, end) in &self.ranges {
            if start > end || end == u32::MAX || start < self.collapsed_below {
                return Err(ErrorKind::MalformedState.into());
            }
            if let Some(prev) = prev_end
                && start <= prev
            {
                return Err(ErrorKind::MalformedState.into());
            }
            if let Some(bound) = exclusive_upper_bound
                && end >= bound
            {
                return Err(ErrorKind::MalformedState.into());
            }
            prev_end = Some(end);
        }
        Ok(())
    }
}

#[cfg(feature = "serde")]
fn deserialize_bounded_vec<'de, D, T, const MAX: usize>(
    deserializer: D,
) -> core::result::Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    struct BoundedVecVisitor<T, const MAX: usize>(core::marker::PhantomData<T>);

    impl<'de, T, const MAX: usize> serde::de::Visitor<'de> for BoundedVecVisitor<T, MAX>
    where
        T: serde::Deserialize<'de>,
    {
        type Value = Vec<T>;

        fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            write!(f, "a sequence of at most {MAX} items")
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> core::result::Result<Vec<T>, A::Error> {
            let cap = seq.size_hint().unwrap_or(0).min(MAX);
            let mut out = Vec::with_capacity(cap);
            while let Some(item) = seq.next_element::<T>()? {
                if out.len() >= MAX {
                    return Err(serde::de::Error::invalid_length(MAX + 1, &self));
                }
                out.push(item);
            }
            Ok(out)
        }
    }

    deserializer.deserialize_seq(BoundedVecVisitor::<T, MAX>(core::marker::PhantomData))
}

#[cfg(feature = "serde")]
fn deserialize_bounded_vecdeque<'de, D, T, const MAX: usize>(
    deserializer: D,
) -> core::result::Result<VecDeque<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    struct BoundedDequeVisitor<T, const MAX: usize>(core::marker::PhantomData<T>);

    impl<'de, T, const MAX: usize> serde::de::Visitor<'de> for BoundedDequeVisitor<T, MAX>
    where
        T: serde::Deserialize<'de>,
    {
        type Value = VecDeque<T>;

        fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            write!(f, "a sequence of at most {MAX} items")
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> core::result::Result<VecDeque<T>, A::Error> {
            let cap = seq.size_hint().unwrap_or(0).min(MAX);
            let mut out = VecDeque::with_capacity(cap);
            while let Some(item) = seq.next_element::<T>()? {
                if out.len() >= MAX {
                    return Err(serde::de::Error::invalid_length(MAX + 1, &self));
                }
                out.push_back(item);
            }
            Ok(out)
        }
    }

    deserializer.deserialize_seq(BoundedDequeVisitor::<T, MAX>(core::marker::PhantomData))
}

#[cfg(feature = "serde")]
#[derive(serde::Deserialize)]
#[serde(rename = "EvictedSet")]
struct EvictedSetUnchecked {
    #[serde(deserialize_with = "deserialize_bounded_vec::<_, _, MAX_EVICTED_RANGES>")]
    ranges: Vec<(u32, u32)>,
    collapsed_below: u32,
}

#[cfg(feature = "serde")]
impl TryFrom<EvictedSetUnchecked> for EvictedSet {
    type Error = crate::error::Error;

    fn try_from(raw: EvictedSetUnchecked) -> Result<Self> {
        let set = Self {
            ranges: raw.ranges,
            collapsed_below: raw.collapsed_below,
        };
        set.validate(None)?;
        Ok(set)
    }
}

#[cfg(feature = "serde")]
fn deserialize_unique_message_keys<'de, D>(
    deserializer: D,
) -> core::result::Result<BTreeMap<u32, MessageKey>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct KeyMapGuard(BTreeMap<u32, MessageKey>);
    impl Drop for KeyMapGuard {
        fn drop(&mut self) {
            for key in self.0.values_mut() {
                key.zeroize();
            }
        }
    }
    struct UniqueKeysVisitor;
    impl<'de> serde::de::Visitor<'de> for UniqueKeysVisitor {
        type Value = BTreeMap<u32, MessageKey>;

        fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("a map of unique message numbers to message keys")
        }

        fn visit_map<A>(self, mut map: A) -> core::result::Result<Self::Value, A::Error>
        where
            A: serde::de::MapAccess<'de>,
        {
            let mut guard = KeyMapGuard(BTreeMap::new());
            while let Some((number, value)) = map.next_entry::<u32, MessageKey>()? {
                let mut value = Zeroizing::new(value);
                if number == u32::MAX {
                    value.zeroize();
                    return Err(serde::de::Error::custom("invalid skipped message number"));
                }
                if guard.0.len() >= MAX_SKIP as usize {
                    value.zeroize();
                    return Err(serde::de::Error::custom("too many skipped message keys"));
                }
                if guard.0.contains_key(&number) {
                    value.zeroize();
                    return Err(serde::de::Error::custom("duplicate skipped message number"));
                }
                guard.0.insert(number, *value);
            }
            Ok(core::mem::take(&mut guard.0))
        }
    }
    deserializer.deserialize_map(UniqueKeysVisitor)
}

/// The message keys skipped in one of the peer's receiving epochs.
#[cfg_attr(test, derive(Clone, PartialEq, Eq))]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub(super) struct SkippedChain {
    epoch_id: EpochId,
    header_key: HeaderKey,
    /// By message number, so the oldest comes first.
    #[cfg_attr(
        feature = "serde",
        serde(deserialize_with = "deserialize_unique_message_keys")
    )]
    keys: BTreeMap<u32, MessageKey>,
    /// Number of peer epochs received after this one.
    age: u32,
    /// Message numbers evicted from this epoch before they arrived.
    evicted: EvictedSet,
}

#[cfg(test)]
impl core::fmt::Debug for SkippedChain {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SkippedChain")
            .field("epoch_id", &self.epoch_id)
            .field("keys", &self.keys.len())
            .field("age", &self.age)
            .field("evicted", &self.evicted)
            .finish_non_exhaustive()
    }
}

impl Zeroize for SkippedChain {
    fn zeroize(&mut self) {
        self.epoch_id.zeroize();
        self.header_key.zeroize();
        for key in self.keys.values_mut() {
            key.zeroize();
        }
        self.keys.clear();
        self.age.zeroize();
        self.evicted.clear();
    }
}

impl Drop for SkippedChain {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SkippedChain {}

impl SkippedChain {
    /// Build a skipped chain entry from a [`SkippedChainKeys`] batch produced by `ratchetx2`.
    pub(super) fn from_batch(batch: SkippedChainKeys) -> Self {
        let epoch_id = batch.epoch_id();
        let header_key = *batch.header_key();
        let mut keys: BTreeMap<u32, MessageKey> = BTreeMap::new();
        for (num, mk) in batch.into_keys() {
            if let Some(existing) = keys.get_mut(&num) {
                existing.zeroize();
            }
            keys.insert(num, *mk);
        }
        Self {
            epoch_id,
            header_key,
            keys,
            age: 0,
            evicted: EvictedSet::default(),
        }
    }

    pub(super) fn epoch_id(&self) -> EpochId {
        self.epoch_id
    }

    pub(super) fn header_key(&self) -> &HeaderKey {
        &self.header_key
    }
}

/// The skipped message keys of the peer's last [`MAX_SKIPPED_CHAINS`] epochs, at most
/// [`MAX_SKIP`] total keys, indexed by `(epoch_id, message_number)`.
#[derive(Default)]
#[cfg_attr(test, derive(Debug, Clone, PartialEq, Eq))]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(try_from = "SkippedKeysUnchecked")
)]
pub(super) struct SkippedKeys {
    /// The epochs with skipped keys left, oldest first.
    chains: VecDeque<SkippedChain>,
}

impl Zeroize for SkippedKeys {
    fn zeroize(&mut self) {
        for chain in &mut self.chains {
            chain.zeroize();
        }
        self.chains.clear();
    }
}

impl Drop for SkippedKeys {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SkippedKeys {}

impl SkippedKeys {
    /// Number of skipped message keys kept across all retained epochs.
    pub(super) fn len(&self) -> u32 {
        self.chains
            .iter()
            .map(|chain| chain.keys.len() as u32)
            .sum()
    }

    /// Iterate over retained skipped epoch chains, oldest first.
    pub(super) fn chains(&self) -> impl Iterator<Item = &SkippedChain> + '_ {
        self.chains.iter()
    }

    /// Number of retained skipped epoch chains.
    #[cfg(test)]
    pub(super) fn chain_count(&self) -> usize {
        self.chains.len()
    }

    /// Look up the skipped message key for `(epoch_id, message_number)`.
    pub(super) fn get(
        &self,
        epoch_id: &EpochId,
        message_number: u32,
    ) -> Option<Zeroizing<MessageKey>> {
        let chain = self
            .chains
            .iter()
            .find(|chain| bool::from(chain.epoch_id.ct_eq(epoch_id)))?;
        chain.keys.get(&message_number).copied().map(Zeroizing::new)
    }

    /// Whether `(epoch_id, message_number)` was previously evicted.
    pub(super) fn is_evicted(&self, epoch_id: &EpochId, message_number: u32) -> bool {
        self.chains
            .iter()
            .find(|chain| bool::from(chain.epoch_id.ct_eq(epoch_id)))
            .is_some_and(|chain| chain.evicted.contains(message_number))
    }

    /// Merge evicted message numbers from the current receiving epoch onto its [`SkippedChain`]
    /// before moving to the next epoch.
    pub(super) fn attach_evicted(&mut self, epoch_id: &EpochId, evicted: &EvictedSet) {
        if evicted.is_empty() {
            return;
        }
        if let Some(chain) = self
            .chains
            .iter_mut()
            .find(|chain| bool::from(chain.epoch_id.ct_eq(epoch_id)))
        {
            chain.evicted.merge_from(evicted);
        }
    }

    /// Forget and zeroize the skipped key for `(epoch_id, message_number)` once consumed.
    /// Drops and zeroizes the epoch entry once no skipped keys remain in it.
    pub(super) fn remove(&mut self, epoch_id: &EpochId, message_number: u32) {
        let Some(index) = self
            .chains
            .iter()
            .position(|chain| bool::from(chain.epoch_id.ct_eq(epoch_id)))
        else {
            return;
        };
        if let Some(key) = self.chains[index].keys.get_mut(&message_number) {
            key.zeroize();
        }
        self.chains[index].keys.remove(&message_number);
        if self.chains[index].keys.is_empty() {
            // Removing drops the SkippedChain, whose Drop impl zeroizes header_key & epoch_id.
            self.chains.remove(index);
        }
    }

    /// The peer moved to its next epoch: age retained chains and drop/zeroize chains beyond
    /// [`MAX_SKIPPED_CHAINS`].
    pub(super) fn next_chain(&mut self) {
        for chain in &mut self.chains {
            chain.age = chain.age.saturating_add(1);
        }
        while let Some(oldest) = self.chains.front()
            && oldest.age >= MAX_SKIPPED_CHAINS_U32
        {
            self.chains.pop_front();
        }
    }

    /// Keep keys skipped in the peer's epochs, then drop and zeroize the oldest keys beyond
    /// [`MAX_SKIP`], invoking `on_evict(epoch_id, message_number)` for each evicted key.
    pub(super) fn extend_with_evictions<T: IntoIterator<Item = SkippedChain>>(
        &mut self,
        chains: T,
        mut on_evict: impl FnMut(EpochId, u32),
    ) {
        for mut chain in chains {
            match self
                .chains
                .iter_mut()
                .find(|kept| bool::from(kept.epoch_id.ct_eq(&chain.epoch_id)))
            {
                Some(kept) => {
                    for (&num, &key) in &chain.keys {
                        if let Some(existing) = kept.keys.get_mut(&num) {
                            existing.zeroize();
                        }
                        kept.keys.insert(num, key);
                    }
                    kept.evicted.merge_from(&chain.evicted);
                    chain.zeroize();
                }
                None if chain.keys.is_empty() => {
                    chain.zeroize();
                }
                None => self.chains.push_back(chain),
            }
        }
        let mut len = self.len();
        while len > MAX_SKIP
            && let Some(oldest) = self.chains.front_mut()
        {
            if let Some(mut entry) = oldest.keys.first_entry() {
                let message_number = *entry.key();
                entry.get_mut().zeroize();
                entry.remove();
                oldest.evicted.insert(message_number);
                let epoch = oldest.epoch_id;
                on_evict(epoch, message_number);
                len -= 1;
            }
            if oldest.keys.is_empty() {
                self.chains.pop_front();
            }
        }
    }

    #[cfg(any(feature = "serde", feature = "prost"))]
    pub(super) fn is_empty(&self) -> bool {
        self.chains.is_empty()
    }

    #[cfg(any(feature = "serde", feature = "prost"))]
    pub(super) fn validate(
        &self,
        current_receiver: Option<(EpochId, &HeaderKey, u32)>,
        next_receiver: Option<&HeaderKey>,
    ) -> Result<()> {
        if self.chains.len() > MAX_SKIPPED_CHAINS {
            return Err(ErrorKind::MalformedState.into());
        }
        let mut seen_epochs: Vec<&EpochId> = Vec::with_capacity(self.chains.len());
        let mut seen_hks: Vec<&HeaderKey> = Vec::with_capacity(self.chains.len());
        let mut previous_age = MAX_SKIPPED_CHAINS_U32;
        let mut remaining = MAX_SKIP;
        for chain in &self.chains {
            let count = u32::try_from(chain.keys.len()).map_err(|_| ErrorKind::MalformedState)?;
            if count == 0
                || count > remaining
                || chain.age >= MAX_SKIPPED_CHAINS_U32
                || chain.age >= previous_age
                || next_receiver.is_some_and(|key| bool::from(key.ct_eq(&chain.header_key)))
                || seen_epochs
                    .iter()
                    .any(|ep| bool::from(ep.ct_eq(&chain.epoch_id)))
                || seen_hks
                    .iter()
                    .any(|key| bool::from(key.ct_eq(&chain.header_key)))
            {
                return Err(ErrorKind::MalformedState.into());
            }
            seen_epochs.push(&chain.epoch_id);
            seen_hks.push(&chain.header_key);
            previous_age = chain.age;
            remaining -= count;

            let bound = if let Some((cur_epoch, cur_hk, cur_next)) = current_receiver {
                if bool::from(chain.epoch_id.ct_eq(&cur_epoch)) {
                    if chain.age != 0 || !bool::from(chain.header_key.ct_eq(cur_hk)) {
                        return Err(ErrorKind::MalformedState.into());
                    }
                    Some(cur_next)
                } else {
                    if chain.age == 0 || bool::from(chain.header_key.ct_eq(cur_hk)) {
                        return Err(ErrorKind::MalformedState.into());
                    }
                    None
                }
            } else {
                None
            };

            let mut prev_number: Option<u32> = None;
            for &number in chain.keys.keys() {
                if number == u32::MAX
                    || prev_number.is_some_and(|prev| number <= prev)
                    || bound.is_some_and(|next| number >= next)
                {
                    return Err(ErrorKind::MalformedState.into());
                }
                prev_number = Some(number);
            }
            chain.evicted.validate(bound)?;
        }
        Ok(())
    }
}

impl Extend<SkippedChain> for SkippedKeys {
    fn extend<T: IntoIterator<Item = SkippedChain>>(&mut self, chains: T) {
        self.extend_with_evictions(chains, |_, _| {});
    }
}

#[cfg(feature = "serde")]
#[derive(serde::Deserialize)]
#[serde(rename = "SkippedKeys")]
struct SkippedKeysUnchecked {
    #[serde(deserialize_with = "deserialize_bounded_vecdeque::<_, _, MAX_SKIPPED_CHAINS>")]
    chains: VecDeque<SkippedChain>,
}

#[cfg(feature = "serde")]
impl Zeroize for SkippedKeysUnchecked {
    fn zeroize(&mut self) {
        for chain in &mut self.chains {
            chain.zeroize();
        }
        self.chains.clear();
    }
}

#[cfg(feature = "serde")]
impl Drop for SkippedKeysUnchecked {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[cfg(feature = "serde")]
impl TryFrom<SkippedKeysUnchecked> for SkippedKeys {
    type Error = crate::error::Error;

    fn try_from(mut raw: SkippedKeysUnchecked) -> Result<Self> {
        let skipped = Self {
            chains: core::mem::take(&mut raw.chains),
        };
        skipped.validate(None, None)?;
        Ok(skipped)
    }
}

/// Protobuf state conversion for skipped and evicted keys (`party.v3`).
#[cfg(feature = "prost")]
mod state {
    use std::collections::{BTreeMap, VecDeque};

    use ratchetx2::{EPOCH_ID_LENGTH, KEY_LENGTH};
    use zeroize::{Zeroize, Zeroizing};

    use super::{EvictedSet, MAX_EVICTED_RANGES, SkippedChain, SkippedKeys};
    use crate::{
        error::{ErrorKind, Result},
        party::{MAX_SKIP, MAX_SKIPPED_CHAINS},
        proto,
    };

    impl EvictedSet {
        pub(in crate::party) fn to_proto(&self) -> (Vec<proto::EvictedRange>, u32) {
            let ranges = self
                .ranges
                .iter()
                .map(|&(start, end)| proto::EvictedRange { start, end })
                .collect();
            (ranges, self.collapsed_below)
        }

        pub(in crate::party) fn from_proto(
            ranges: &[proto::EvictedRange],
            collapsed_below: u32,
        ) -> Result<Self> {
            if ranges.len() > MAX_EVICTED_RANGES {
                return Err(ErrorKind::MalformedState.into());
            }
            let set = Self {
                ranges: ranges.iter().map(|r| (r.start, r.end)).collect(),
                collapsed_below,
            };
            set.validate(None)?;
            Ok(set)
        }
    }

    impl SkippedKeys {
        /// The chains as protobuf messages, oldest first.
        pub(in crate::party) fn to_proto(&self) -> Vec<proto::SkippedChain> {
            self.chains
                .iter()
                .map(|chain| {
                    let (evicted, evicted_below) = chain.evicted.to_proto();
                    proto::SkippedChain {
                        epoch_id: chain.epoch_id.to_vec(),
                        header_key: chain.header_key.to_vec(),
                        message_keys: chain
                            .keys
                            .iter()
                            .map(|(&message_number, message_key)| proto::MessageKey {
                                message_number,
                                key: message_key.to_vec(),
                            })
                            .collect(),
                        age: chain.age,
                        evicted,
                        evicted_below,
                    }
                })
                .collect()
        }

        /// Decode from protobuf, enforcing [`MAX_SKIPPED_CHAINS`] and [`MAX_SKIP`] before
        /// allocating key maps.
        pub(in crate::party) fn from_proto(chains: &[proto::SkippedChain]) -> Result<Self> {
            if chains.len() > MAX_SKIPPED_CHAINS {
                return Err(ErrorKind::MalformedState.into());
            }
            let mut total_keys: u32 = 0;
            for chain in chains {
                if chain.message_keys.is_empty() {
                    return Err(ErrorKind::MalformedState.into());
                }
                let chain_len = u32::try_from(chain.message_keys.len())
                    .map_err(|_| ErrorKind::MalformedState)?;
                total_keys = total_keys
                    .checked_add(chain_len)
                    .ok_or(ErrorKind::MalformedState)?;
                if total_keys > MAX_SKIP {
                    return Err(ErrorKind::MalformedState.into());
                }
            }

            let mut skipped = Self {
                chains: VecDeque::with_capacity(chains.len()),
            };
            for chain in chains {
                let mut decoded_chain = SkippedChain {
                    epoch_id: fixed::<EPOCH_ID_LENGTH>(&chain.epoch_id)?,
                    header_key: *Zeroizing::new(fixed::<KEY_LENGTH>(&chain.header_key)?),
                    keys: BTreeMap::new(),
                    age: chain.age,
                    evicted: EvictedSet::from_proto(&chain.evicted, chain.evicted_below)?,
                };
                for message_key in &chain.message_keys {
                    if message_key.message_number == u32::MAX {
                        return Err(ErrorKind::MalformedState.into());
                    }
                    let next_key = Zeroizing::new(fixed::<KEY_LENGTH>(&message_key.key)?);
                    if let Some(mut duplicate) = decoded_chain
                        .keys
                        .insert(message_key.message_number, *next_key)
                    {
                        duplicate.zeroize();
                        return Err(ErrorKind::MalformedState.into());
                    }
                }
                skipped.chains.push_back(decoded_chain);
            }
            skipped.validate(None, None)?;
            Ok(skipped)
        }
    }

    fn fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N]> {
        bytes
            .try_into()
            .map_err(|_| ErrorKind::MalformedState.into())
    }
}
