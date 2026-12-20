// Derive the testnet account-0 keys from a 64-byte BIP 39 seed (hex on stdin), straight from zcash_keys,
// without the TNWG crate. Prints: ufvk, uivk, the first two addresses with a Sapling receiver, transparent index 0.
use std::io::Read;
use zcash_keys::keys::{UnifiedAddressRequest, UnifiedSpendingKey};
use zcash_protocol::consensus::TEST_NETWORK as N;
use zip32::{AccountId, DiversifierIndex};
fn main() {
    let mut s = String::new();
    std::io::stdin().read_to_string(&mut s).unwrap();
    let seed = hex::decode(s.trim()).unwrap();
    let usk = UnifiedSpendingKey::from_seed(&N, &seed, AccountId::ZERO).unwrap();
    let ufvk = usk.to_unified_full_viewing_key();
    println!("ufvk {}", ufvk.encode(&N).unwrap());
    println!("uivk {}", ufvk.to_unified_incoming_viewing_key().encode(&N).unwrap());
    let mut j = DiversifierIndex::new();
    for _ in 0..2 {
        let (ua, idx) = ufvk.find_address(j, UnifiedAddressRequest::AllAvailableKeys).unwrap();
        let i = u32::try_from(idx).unwrap();
        println!("addr {} {}", i, ua.encode(&N));
        println!("recv {} {} {} {}", i, ua.sapling().map(|x| zcash_keys::encoding::encode_payment_address_p(&N, x)).unwrap_or_default(), ua.transparent().map(|x| zcash_keys::encoding::encode_transparent_address_p(&N, x)).unwrap_or_default(), ua.has_orchard());
        j = DiversifierIndex::from(i + 1);
    }
    use zcash_transparent::keys::IncomingViewingKey;
    let t = ufvk.p2pkh().unwrap().derive_external_ivk().unwrap()
        .derive_address(zcash_transparent::keys::NonHardenedChildIndex::ZERO).unwrap();
    println!("t0 {}", zcash_keys::encoding::encode_transparent_address_p(&N, &t));
}
