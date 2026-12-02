
use std::cmp::min;

use cbc_mac::Mac;
use cipher::StreamCipher;
use cipher::typenum::{ U4, U16, Unsigned};
use cipher::block_padding::NoPadding ;
use cmac::block_api::CmacCipher;
use hybrid_array::{Array, ArraySize};


pub trait BlockAligned {
    const IS_BLOCK_ALIGNED: bool;
}

#[derive(Clone, Copy)]
pub enum VariantValue {
    Encryption = 0x45,
    MAC = 0x4d,
}

#[derive(Clone, Copy, PartialEq)]
pub enum KeyUsageIndicatorForKeyDerivation {
    EncryptionCBC = 0x0000,
    MAC = 0x0001,
    EncryptionCTR = 0x0002,

}

#[derive(Clone, Copy, PartialEq)]
pub enum KBPKAlgorithm {
    Unknown = -1,
    Tdes2Key = 0,
    Tdes3Key = 1,
    Aes128 = 2,
    Aes192 = 3,
    Aes256 = 4,
}

/// Cryptographic operations for KeyBlocks using CBC mode for encryption and a truncated CBC_MAC for authentication.
/// Encryption and authentication keys are variants of the key block protection key
/// Used in Key Block versions A & C
pub struct KeyBlockCrypto1 <TCphr: cipher::KeySizeUser> 
{
    kbak: Array::<u8, TCphr::KeySize>,
    kbek: Array::<u8, TCphr::KeySize>,
}

impl<TCphr> BlockAligned for KeyBlockCrypto1<TCphr>
where TCphr: cipher::KeySizeUser,
{
    const IS_BLOCK_ALIGNED: bool = true; 
}
impl<TCphr> aead::AeadCore for KeyBlockCrypto1<TCphr>
where TCphr: cipher::KeySizeUser,
    //TCphr::BlockSize: aead_old::generic_array::ArrayLength<u8>
{
    type NonceSize = U16;
    type TagSize = U4;
    
    const TAG_POSITION: aead::TagPosition = aead::TagPosition::Postfix;
    //type CiphertextOverhead = TCphr::BlockSize;
    
    //const TAG_POSITION: aead::TagPosition = aead::TagPosition::Postfix;
}


// ;l
impl<TCphr> cipher::KeySizeUser for KeyBlockCrypto1<TCphr>
where TCphr: cipher::KeySizeUser + cipher::BlockSizeUser,
//    TCphr::KeySize: aead_old::generic_array::ArrayLength<u8>
{
    type KeySize = TCphr::KeySize;
}
// impl<TCphr> cipher_old::BlockSizeUser for KeyBlockCrypto1<TCphr>
// where TCphr: cipher::KeySizeUser + cipher::BlockSizeUser,
//     TCphr::BlockSize: aead_old::generic_array::ArrayLength<u8>
// {
//     type BlockSize = TCphr::BlockSize;
// }
impl<TCphr> cipher::BlockSizeUser for KeyBlockCrypto1<TCphr>
where TCphr: cipher::KeySizeUser + cipher::BlockSizeUser,
//    TCphr::BlockSize: aead_old::generic_array::ArrayLength<u8>
{
    type BlockSize = TCphr::BlockSize;
}



// impl<TCphr> KeyBlockCrypto1<TCphr>
//     where TCphr: cipher::KeySizeUser + cipher::BlockSizeUser, // + cipher_old::KeySizeUser,
// {
//     fn variant_key (kpbk: &Array<u8,<TCphr as cipher::KeySizeUser>::KeySize>, variant_value: VariantValue ) -> Array<u8,<TCphr as cipher::KeySizeUser>::KeySize>
//     {
//         let mut newkey = kpbk.clone();
        
//         newkey.iter_mut().for_each ( |v| *v ^= variant_value as u8);
//         return newkey;
//     }
// }

impl<TCphr> KeyBlockCrypto1<TCphr>
    where TCphr: cipher::KeySizeUser + cipher::BlockSizeUser,
{
    fn variant_key2 (kpbk: &Array<u8,<KeyBlockCrypto1<TCphr> as aead::KeySizeUser>::KeySize>, variant_value: VariantValue ) -> Array<u8,TCphr::KeySize>
    {
        // let mut newkey = kpbk.clone();
        // newkey.iter_mut().for_each ( |v| *v ^= variant_value as u8);
        // return newkey;
        kpbk.iter().map(|v| v ^ (variant_value as u8)).collect()
    }
}

// impl<TCphr> cipher_old::KeyInit for KeyBlockCrypto1<TCphr>
// where TCphr: cipher::KeyInit + cipher::BlockSizeUser + cipher_old::KeySizeUser,
//     KeyBlockCrypto1<TCphr>: cipher::KeySizeUser+ cipher_old::KeySizeUser,
// {
//     fn new(key: &aead_old::Key<Self>) -> Self {
//         let key = Array::<u8, <TCphr as cipher::KeySizeUser>::KeySize>::clone_from_slice(key.as_slice());
//         Self { 
//             kbak: KeyBlockCrypto1::<TCphr>::variant_key(&key, VariantValue::MAC),
//             kbek: KeyBlockCrypto1::<TCphr>::variant_key(&key, VariantValue::Encryption),
//         }
//     }
// }
impl<TCphr> cipher::KeyInit for KeyBlockCrypto1<TCphr>
where TCphr: cipher::KeyInit + cipher::BlockSizeUser,
    KeyBlockCrypto1<TCphr>: cipher::KeySizeUser //+ cipher_old::KeySizeUser,
{
    fn new(key: &aead::Key<Self>) -> Self {
        //todo!()
        //let key = Array::<u8, TCphr::KeySize>::clone_from_slice(key.as_slice());
        Self { 
            kbak: Self::variant_key2(key, VariantValue::MAC),
            kbek: Self::variant_key2(key, VariantValue::Encryption),
        }
    }
}


// impl<TCphr> aead_old::AeadInPlace for KeyBlockCrypto1<TCphr>
// //where TCphr: cipher::BlockSizeUser+ cipher::KeySizeUser + cipher::BlockCipher + Clone + cipher::BlockEncrypt + cipher::KeyInit + cipher::BlockDecrypt,
// where  
//     TCphr: cipher::KeySizeUser + cipher::BlockSizeUser + cipher::BlockCipherEncrypt + aead::KeyInit + cipher::BlockCipherDecrypt + CmacCipher,
//     TCphr::BlockSize: aead_old::generic_array::ArrayLength<u8>,
//     cipher::Array<u8, <TCphr as cipher::BlockSizeUser>::BlockSize>: dbl::Dbl,
//     <TCphr as cipher::BlockSizeUser>::BlockSize: cipher::typenum::NonZero,

//     // TCphr: cipher::BlockSizeUser+ cipher::KeySizeUser + Clone + cipher::KeyInit + cipher::BlockCipherEncrypt + cipher::BlockCipherDecrypt,
    
//     // TCphr::BlockSize: IsLess<U256>,
//     // Le<TCphr::BlockSize, U256>: NonZero,
//     // <TCphr as cipher::BlockSizeUser>::BlockSize: cipher_old::ArrayLength<u8>,

//     // TCphr: cbc_mac::SmallBlockSizeUser,
//     // <TCphr as cbc_mac::SmallBlockSizeUser>::_BlockSize: cbc_mac::digest::block_buffer::BlockSizes,
//     //<TCphr as cbc_mac::SmallBlockSizeUser>::_BlockSize: Cmp<UInt<UInt<UInt<UInt<UInt<UInt<UInt<UInt<UInt<UTerm, B1>, B0>, B0>, B0>, B0>, B0>, B0>, B0>, B0>>

//     //Le<TCphr::BlockSize, U256>: NonZero,
//     //<TCphr as cbc_mac::SmallBlockSizeUser>::_BlockSize: cipher::typenum::Cmp<U256>,
//     //TCphr::BlockSize: cbc_mac::digest::block_api::BlockSizes,
//     //<TCphr as cbc_mac::SmallBlockSizeUser>::_BlockSize: cipher::typenum::Cmp<U256>,
//     //<TCphr as cbc_mac::SmallBlockSizeUser>::_BlockSize: IsLessPrivate<UInt<UInt<UInt<UInt<UInt<UInt<UInt<UInt<UInt<UTerm, B1>, B0>, B0>, B0>, B0>, B0>, B0>, B0>, B0>, <<TCphr as SmallBlockSizeUser>::_BlockSize as Cmp<UInt<UInt<UInt<UInt<UInt<UInt<UInt<UInt<UInt<UTerm, B1>, B0>, B0>, B0>, B0>, B0>, B0>, B0>, B0>>>::Output>
// {
//     fn encrypt_in_place_detached( &self, nonce: &aead_old::Nonce<Self>, associated_data: &[u8], confidential_data: &mut [u8] ) -> aead_old::Result<aead_old::Tag<Self>> {

//         let ivlen = <cbc::Encryptor::<TCphr> as cipher::IvSizeUser>::IvSize::to_usize();

//         let encryptor = <cbc::Encryptor::<TCphr> as cbc::cipher::KeyIvInit>::new(&self.kbek, Array::from_slice(&nonce[0..ivlen]));
//         //match encryptor.encrypt_padded::<NoPadding>(confidential_data, confidential_data.len()) {
//         match cipher::BlockModeEncrypt::encrypt_padded::<NoPadding>(encryptor, confidential_data, confidential_data.len()) {

//             Err(_) => return Err(aead_old::Error),
//             Ok(_) => (),
//         };

//         let mut mac = <cbc_mac::CbcMac::<TCphr> as cbc_mac::KeyInit>::new(&self.kbak);
        
//         mac.update ( nonce.as_slice() );
//         mac.update ( associated_data );

//         mac.update ( confidential_data);
                
//         let tag_bytes = mac.finalize().into_bytes();
                      
//         return Ok(GenericArray::<u8, Self::TagSize>::clone_from_slice(&tag_bytes[..Self::TagSize::to_usize()]));
//     }

//     fn decrypt_in_place_detached( &self, nonce: &aead_old::Nonce<Self>, associated_data: &[u8], confidential_data: &mut [u8], macv: &aead_old::Tag<Self> ) -> aead_old::Result<()> {

//         let mut mac = <cmac::Cmac::<TCphr> as cmac::KeyInit>::new(&self.kbak);
//         mac.update ( nonce.as_slice() );
//         mac.update ( associated_data );
//         mac.update ( confidential_data);
        
//         match mac.verify_truncated_left ( macv.as_slice() ) {
//             Err(_) => return Err(aead_old::Error),
//             Ok(_) => (),
//         }

//         let ivlen = <cbc::Decryptor::<TCphr> as cipher::IvSizeUser>::IvSize::to_usize();
//         let decryptor = <cbc::Decryptor::<TCphr> as cbc::cipher::KeyIvInit>::new(&self.kbek, Array::from_slice(&nonce[0..ivlen]));
//         //match decryptor.decrypt_padded_mut::<NoPadding>( confidential_data) {
//         match cipher::BlockModeDecrypt::decrypt_padded::<NoPadding>(decryptor, confidential_data) {
//             Err(_) => return Err(aead_old::Error),
//             Ok(_) => return Ok(())
//         }
//     }
//}

impl<TCphr> aead::AeadInOut for KeyBlockCrypto1<TCphr>
where TCphr: cipher::BlockSizeUser + cipher::KeySizeUser + CmacCipher + cipher::KeyInit  + cipher::BlockCipherDecrypt,
    //TCphr::BlockSize: aead_old::generic_array::ArrayLength<u8>,
    <TCphr as cbc_mac::SmallBlockSizeUser>::_BlockSize: std::ops::Sub<U4>,
    <<TCphr as cbc_mac::SmallBlockSizeUser>::_BlockSize as std::ops::Sub<U4>>::Output: ArraySize
{
    fn encrypt_inout_detached(
        &self,
        nonce: &aead::Nonce<Self>,
        associated_data: &[u8],
        mut buffer: cipher::InOutBuf<'_, '_, u8>,
    ) -> aead::Result<aead::Tag<Self>> {
        let ivlen = <cbc::Encryptor::<TCphr> as cipher::IvSizeUser>::IvSize::USIZE;

        //let iv = Array::split::<<cbc::Encryptor::<TCphr> as cipher::IvSizeUser>::IvSize>(*nonce);
        //let iv = nonce.split::<cbc::Encryptor::<TCphr> as cipher::IvSizeUser>::IvSize();

        let encryptor = <cbc::Encryptor::<TCphr> as cbc::cipher::KeyIvInit>::new(&self.kbek, nonce[0..ivlen].as_ref().try_into().unwrap());
        let len = buffer.len();
        //match encryptor.encrypt_padded::<NoPadding>(confidential_data, confidential_data.len()) {
        match cipher::BlockModeEncrypt::encrypt_padded::<NoPadding>(encryptor, buffer.get_out(), len) {

            Err(_) => return Err(aead::Error),
            Ok(_) => (),
        };

        let mut mac = <cbc_mac::CbcMac::<TCphr> as cbc_mac::KeyInit>::new(&self.kbak);
        
        mac.update ( nonce.as_slice() );
        mac.update ( associated_data );
        mac.update ( buffer.get_out());
                
        let tag_bytes = mac.finalize().into_bytes();
        let (tag2, _) = Array::split::<Self::TagSize>(tag_bytes);
        return Ok(tag2)                      
        //return Ok(Array::<u8, Self::TagSize>::clone_from_slice(&tag_bytes[..Self::TagSize::USIZE]));
    }

    fn decrypt_inout_detached(
        &self,
        nonce: &aead::Nonce<Self>,
        associated_data: &[u8],
        mut buffer: cipher::InOutBuf<'_, '_, u8>,
        tag: &aead::Tag<Self>,
    ) -> aead::Result<()> {

        let mut mac = <cbc_mac::CbcMac::<TCphr> as cbc_mac::KeyInit>::new(&self.kbak);
        mac.update ( nonce.as_slice() );
        mac.update ( associated_data );
        mac.update ( buffer.get_out());
        
        match mac.verify_truncated_left ( tag.as_slice() ) {
            Err(_) => return Err(aead::Error),
            Ok(_) => (),
        }

        let ivlen = <cbc::Decryptor::<TCphr> as cipher::IvSizeUser>::IvSize::USIZE;
        let decryptor = <cbc::Decryptor::<TCphr> as cbc::cipher::KeyIvInit>::new(&self.kbek, nonce[0..ivlen].as_ref().try_into().unwrap());
        //match decryptor.decrypt_padded_mut::<NoPadding>( confidential_data) {
        match cipher::BlockModeDecrypt::decrypt_padded::<NoPadding>(decryptor, buffer.get_out()) {
            Err(_) => return Err(aead::Error),
            Ok(_) => return Ok(())
        }
    }
}


// impl<TCphr> aead::AeadInPlace for KeyBlockCrypto1<TCphr>
// //where TCphr: cipher::BlockSizeUser+ cipher::KeySizeUser + cipher::BlockCipher + Clone + cipher::BlockEncrypt + cipher::KeyInit + cipher::BlockDecrypt,
// where  
//     TCphr: cipher::BlockSizeUser + cipher::KeySizeUser + CmacCipher + cipher::KeyInit,
//     // TCphr: cipher::KeySizeUser + cipher::BlockSizeUser + cipher::BlockCipherEncrypt + aead::KeyInit + cipher::BlockCipherDecrypt + CmacCipher,
//     TCphr::BlockSize: aead_old::generic_array::ArrayLength<u8>,
//     // cipher::Array<u8, <TCphr as cipher::BlockSizeUser>::BlockSize>: dbl::Dbl,
//     // <TCphr as cipher::BlockSizeUser>::BlockSize: cipher::typenum::NonZero,
// {
//     fn encrypt_in_place(
//         &self,
//         nonce: &aead::Nonce<Self>,
//         associated_data: &[u8],
//         buffer: &mut dyn aead::Buffer,
//     ) -> aead::Result<()> {
//         todo!()
//     }

//     fn encrypt_in_place_detached(
//         &self,
//         nonce: &aead::Nonce<Self>,
//         associated_data: &[u8],
//         buffer: &mut [u8],
//     ) -> aead::Result<aead::Tag<Self>> {
//         let ivlen = <cbc::Encryptor::<TCphr> as cipher::IvSizeUser>::IvSize::to_usize();

//         let encryptor = <cbc::Encryptor::<TCphr> as cbc::cipher::KeyIvInit>::new(&self.kbek, Array::from_slice(&nonce[0..ivlen]));
//         //match encryptor.encrypt_padded::<NoPadding>(confidential_data, confidential_data.len()) {
//         match cipher::BlockModeEncrypt::encrypt_padded::<NoPadding>(encryptor, buffer, buffer.len()) {

//             Err(_) => return Err(aead::Error),
//             Ok(_) => (),
//         };

//         println! ( "enc key: {:02x?}", self.kbek );
//         println! ( "auth key: {:02x?}", self.kbak );
//         println! ( "Iv: {:02x?}", &nonce[0..ivlen]);
//         println! ( "Encrypted data: {:02x?}", buffer );
//         println!( "Associated data: {:02x?}", associated_data );

//         let mut mac = <cmac::Cmac::<TCphr> as cmac::KeyInit>::new(&self.kbak);
        
//         mac.update ( nonce.as_slice() );
//         mac.update ( associated_data );

//         mac.update ( buffer);
                
//         let tag_bytes = mac.finalize().into_bytes();
                      
//         return Ok(Array::<u8, Self::TagSize>::clone_from_slice(&tag_bytes[..Self::TagSize::to_usize()]));
//     }

//     fn decrypt_in_place(
//         &self,
//         nonce: &aead::Nonce<Self>,
//         associated_data: &[u8],
//         buffer: &mut dyn aead::Buffer,
//     ) -> aead::Result<()> {
//         todo!()
//     }

//     fn decrypt_in_place_detached(
//         &self,
//         nonce: &aead::Nonce<Self>,
//         associated_data: &[u8],
//         buffer: &mut [u8],
//         tag: &aead::Tag<Self>,
//     ) -> aead::Result<()> {
//         todo!()
//     }
// }










/// Cryptographic operations for KeyBlocks using CBC mode for encryption and C_MAC for authentication.
/// Encryption and authentication keys are derived from the key block protection key using CMAC as a one-way function
/// Used in Key Block versions B & D

pub struct KeyBlockCrypto2 <TCphr: cipher::KeySizeUser> 
{
    kbak: Array::<u8, TCphr::KeySize>,
    kbek: Array::<u8, TCphr::KeySize>,
}

// impl<TCphr> AeadCore for KeyBlockCrypto2<TCphr>
// where TCphr: cipher::KeySizeUser + cipher::BlockSizeUser,
//     <TCphr as cipher::BlockSizeUser>::BlockSize: cipher_old::ArrayLength<u8>
// {
//     type NonceSize = U16;
//     type TagSize = TCphr::BlockSize;
//     type CiphertextOverhead = TCphr::BlockSize;
// }

impl<TCphr> BlockAligned for KeyBlockCrypto2<TCphr>
where TCphr: cipher::KeySizeUser + cipher::BlockSizeUser,
    //<TCphr as cipher::BlockSizeUser>::BlockSize: cipher_old::ArrayLength<u8>
{
    const IS_BLOCK_ALIGNED: bool = true;
}

impl<TCphr> aead::AeadCore for KeyBlockCrypto2<TCphr>
where TCphr: cipher::KeySizeUser + cipher::BlockSizeUser,
    //<TCphr as cipher::BlockSizeUser>::BlockSize: cipher_old::ArrayLength<u8>
{
    type NonceSize = U16;
    type TagSize = TCphr::BlockSize;
    
    const TAG_POSITION: aead::TagPosition = aead::TagPosition::Postfix;
    
}

// impl<TCphr> cipher_old::KeySizeUser for KeyBlockCrypto2<TCphr>
// where
//     TCphr: cipher::KeySizeUser + cipher::BlockSizeUser,
//     <TCphr as aead::KeySizeUser>::KeySize: cipher_old::ArrayLength<u8>
// {
//     type KeySize = TCphr::KeySize;
// }
impl<TCphr> cipher::KeySizeUser for KeyBlockCrypto2<TCphr>
where
    TCphr: cipher::KeySizeUser + cipher::BlockSizeUser,
    //<TCphr as aead::KeySizeUser>::KeySize: cipher_old::ArrayLength<u8>
{
    type KeySize = TCphr::KeySize;
}
// impl<TCphr> cipher_old::BlockSizeUser for KeyBlockCrypto2<TCphr>
// where
//     TCphr: cipher::KeySizeUser + cipher::BlockSizeUser,
//     <TCphr as cipher::BlockSizeUser>::BlockSize: cipher_old::ArrayLength<u8>
// {
//     type BlockSize = TCphr::BlockSize;
// }
impl<TCphr> cipher::BlockSizeUser for KeyBlockCrypto2<TCphr>
where
    TCphr: cipher::KeySizeUser + cipher::BlockSizeUser,
    //<TCphr as cipher::BlockSizeUser>::BlockSize: cipher_old::ArrayLength<u8>
{
    type BlockSize = TCphr::BlockSize;
}



impl<TCphr> KeyBlockCrypto2<TCphr>
//where TCphr: cipher::BlockSizeUser + cipher::KeySizeUser + cipher::BlockCipher + Clone + cipher::BlockEncrypt + cipher::KeyInit + cipher::BlockDecrypt + cipher::AlgorithmName,
where 
    TCphr: cipher::KeySizeUser + cipher::BlockSizeUser + cipher::BlockCipherEncrypt + CmacCipher + cipher::KeyInit,
    //<TCphr as aead::KeySizeUser>::KeySize: cipher_old::ArrayLength<u8>
    //TCphr: cipher::BlockSizeUser + cipher::KeySizeUser + Clone + cipher::KeyInit + cipher::AlgorithmName + cipher::BlockSizeUser,
    //cipher::Block<TCphr>: Dbl,
    //CoreWrapper<CmacCore<TCphr>>: KeySizeUser,
    //TCphr::BlockSize: IsLess<U256>,
    //Le<TCphr::BlockSize, U256>: NonZero,
    //<TCphr as cipher::BlockSizeUser>::BlockSize: PartialDiv::<U4>,
    //<<TCphr as cipher_old::BlockSizeUser>::BlockSize as PartialDiv<U4>>::Output: cipher_old::ArrayLength<u32>,
{
    //fn derive_key (kpbk: &GenericArray::<u8,TCphr::KeySize>, algorithm: KBPKAlgorithm, keyusageindicator: KeyUsageIndicatorForKeyDerivation) -> GenericArray<u8,TCphr::KeySize>
    fn derive_key (kpbk: &Array::<u8,TCphr::KeySize>, algorithm: KBPKAlgorithm, keyusageindicator: KeyUsageIndicatorForKeyDerivation) -> Array<u8,TCphr::KeySize>
    {
        let keysize = TCphr::key_size();
        let mut newkey = Array::<u8,TCphr::KeySize>::default();

        let mut derivation_data = [ 0u8, 0u8, keyusageindicator as u8, 0, 0, algorithm as u8, ((keysize*8)>> 8)as u8, (keysize*8) as u8 ];
        
        let mut i = 0;
        while i < keysize
        {
            derivation_data[0] += 1;
            
            let mut mac2 = <cmac::Cmac::<TCphr> as cmac::KeyInit>::new(kpbk);

            mac2.update ( &derivation_data);
            let out = mac2.finalize().into_bytes();
            
            newkey[i..min(i+out.len(),keysize)].clone_from_slice(&out[..min(out.len(), keysize-i)]);
            i = i + out.len();
        }
        return newkey;
    }

    fn get_kbpk_algorithm2 () -> KBPKAlgorithm
    {
        match ( TCphr::block_size(), TCphr::key_size() ) {
            (8, 16) => KBPKAlgorithm::Tdes2Key,
            (8, 24) => KBPKAlgorithm::Tdes3Key,
            (16, 16) => KBPKAlgorithm::Aes128,
            (16, 24) => KBPKAlgorithm::Aes192,
            (16, 32) => KBPKAlgorithm::Aes256,
            _ => KBPKAlgorithm::Unknown
        }
    }
}

// impl<TCphr> cipher_old::KeyInit for KeyBlockCrypto2<TCphr>
// //where TCphr: BlockSizeUser + KeySizeUser + BlockCipher + Clone + BlockEncrypt + KeyInit + BlockDecrypt + AlgorithmName,
// where 
//     // TCphr: cipher::KeySizeUser + cipher::BlockSizeUser,
//     // <TCphr as aead::KeySizeUser>::KeySize: cipher_old::ArrayLength<u8>

//     TCphr: cipher::KeySizeUser + cipher::BlockSizeUser + cipher::BlockCipherEncrypt + CmacCipher + cipher::KeyInit,
//     <TCphr as aead::KeySizeUser>::KeySize: cipher_old::ArrayLength<u8>
//     // TCphr: cipher::BlockSizeUser + cipher::KeySizeUser + Clone + cipher::KeyInit + cipher::AlgorithmName + cipher::BlockSizeUser,
//     // cipher::Block<TCphr>: dbl::Dbl,
//     // TCphr::BlockSize: IsLess<U256>,
//     // Le<TCphr::BlockSize, U256>: NonZero,
//     // <TCphr as cipher::BlockSizeUser>::BlockSize: PartialDiv::<U4>,
//     // <<TCphr as cipher::BlockSizeUser>::BlockSize as PartialDiv<U4>>::Output: cipher_old::ArrayLength<u32>
// {
//     fn new(key: &aead_old::Key<Self>) -> Self {
//         let kbpk_alg = KeyBlockCrypto2::<TCphr>::get_kbpk_algorithm2();
//         let kbak = KeyBlockCrypto2::<TCphr>::derive_key(&key, kbpk_alg, KeyUsageIndicatorForKeyDerivation::MAC);
//         let kbek =KeyBlockCrypto2::<TCphr>::derive_key(&key, kbpk_alg, KeyUsageIndicatorForKeyDerivation::EncryptionCBC);
//         Self { kbak: Array::from_slice(&kbak).clone(), kbek: Array::from_slice(&kbek).clone() }
//     }
// }

impl<TCphr> cipher::KeyInit for KeyBlockCrypto2<TCphr>
//where TCphr: BlockSizeUser + KeySizeUser + BlockCipher + Clone + BlockEncrypt + KeyInit + BlockDecrypt + AlgorithmName,
where 
    // TCphr: cipher::KeySizeUser + cipher::BlockSizeUser,
    // <TCphr as aead::KeySizeUser>::KeySize: cipher_old::ArrayLength<u8>

    TCphr: cipher::KeySizeUser + cipher::BlockSizeUser + cipher::BlockCipherEncrypt + CmacCipher + cipher::KeyInit,
    //<TCphr as aead::KeySizeUser>::KeySize: cipher_old::ArrayLength<u8>
{
    fn new(key: &aead::Key<Self>) -> Self {
        //<Self as cipher_old::KeyInit>::new( GenericArray::from_slice(&key) )
        let kbpk_alg = KeyBlockCrypto2::<TCphr>::get_kbpk_algorithm2();
        let kbak = KeyBlockCrypto2::<TCphr>::derive_key(&key, kbpk_alg, KeyUsageIndicatorForKeyDerivation::MAC);
        let kbek =KeyBlockCrypto2::<TCphr>::derive_key(&key, kbpk_alg, KeyUsageIndicatorForKeyDerivation::EncryptionCBC);

        // Hack to adapt to error in Nexo card protocol security v4.0, the second part of 192 bit AES is the same as the Mac Key
        #[cfg(feature = "hacks")]
        if kbek.as_slice() == &hex_literal::hex!("6BBAA4CF1C1A01E9BF0A0DAF0724A56AA65ED42907A87726") {
            return Self { kbak, kbek: hex_literal::hex!("6BBAA4CF1C1A01E9BF0A0DAF0724A56AC535817F63E28646").as_slice().try_into().unwrap()}
        }
        Self { kbak, kbek }
    }
}


// impl<TCphr> AeadInPlace for KeyBlockCrypto2<TCphr>
// //where TCphr: BlockSizeUser+ KeySizeUser + BlockCipher + Clone + BlockEncrypt + KeyInit + BlockDecrypt + AlgorithmName,
// where 
//     // TCphr: cipher::BlockSizeUser+ cipher::KeySizeUser + Clone + cipher::KeyInit + cipher::AlgorithmName + cipher::BlockCipherDecrypt + cipher::BlockCipherEncrypt,
//     // cipher::Block<TCphr>: Dbl,
//     // TCphr::BlockSize: IsLess<U256>,
//     // Le<TCphr::BlockSize, U256>: NonZero,
//     // <TCphr as cipher::BlockSizeUser>::BlockSize: PartialDiv::<U4>,
//     // <<TCphr as cipher::BlockSizeUser>::BlockSize as PartialDiv<U4>>::Output: cipher_old::ArrayLength<u32>,    
//     // <TCphr as cipher::BlockSizeUser>::BlockSize: cipher_old::ArrayLength<u8>
    
//     TCphr: cipher::KeySizeUser + cipher::BlockSizeUser + cipher::BlockCipherEncrypt + cipher::BlockCipherDecrypt + CmacCipher + cipher::KeyInit,
//     <TCphr as cipher::BlockSizeUser>::BlockSize: cipher_old::ArrayLength<u8>,
//     <TCphr as aead::KeySizeUser>::KeySize: cipher_old::ArrayLength<u8>
// {

//     fn encrypt_in_place_detached( &self, nonce: &aead_old::Nonce<Self>, associated_data: &[u8], confidential_data: &mut [u8] ) -> aead_old::Result<aead_old::Tag<Self>> {
//         let mut mac = <cmac::Cmac::<TCphr> as cmac::KeyInit>::new(&self.kbak);
//         mac.update ( nonce.as_slice() );
//         mac.update ( associated_data );
//         mac.update ( confidential_data);
         
//         let macv = mac.finalize().into_bytes(); 

//         let encryptor = <cbc::Encryptor::<TCphr> as cbc::cipher::KeyIvInit>::new(&self.kbek, &macv);
//         //match encryptor.encrypt_padded_mut::<NoPadding>(confidential_data, confidential_data.len()) {
//         match cipher::BlockModeEncrypt::encrypt_padded::<NoPadding>(encryptor, confidential_data, confidential_data.len()) {
//             Err(_) => return Err(aead_old::Error),
//             Ok(_) => (),
//         };

//         return Ok(GenericArray::from_slice(&macv).clone());
//     }

//     fn decrypt_in_place_detached( &self, nonce: &aead_old::Nonce<Self>, associated_data: &[u8], confidential_data: &mut [u8], macv: &aead_old::Tag<Self> ) -> aead_old::Result<()> {
//         let decryptor = <cbc::Decryptor::<TCphr> as cbc::cipher::KeyIvInit>::new(&self.kbek, Array::from_slice(macv.as_slice()));
     
//         //match decryptor.decrypt_padded_mut::<NoPadding>( confidential_data) {
//         match cipher::BlockModeDecrypt::decrypt_padded::<NoPadding>(decryptor, confidential_data) {
//             Err(_) => return Err(aead_old::Error),
//             Ok(_) => ()
//         }

//         let mut mac = <cmac::Cmac::<TCphr> as cmac::KeyInit>::new(&self.kbak);
    
//         mac.update ( nonce.as_slice() );
//         mac.update ( associated_data );
//         mac.update ( confidential_data );
        
//         match mac.verify ( Array::from_slice(&macv) ) {
//             Err(_) => return Err(aead_old::Error),
//             Ok(_) => return Ok(())
//         }
//     }
// }



impl<TCphr> aead::AeadInOut for KeyBlockCrypto2<TCphr>
//where TCphr: BlockSizeUser+ KeySizeUser + BlockCipher + Clone + BlockEncrypt + KeyInit + BlockDecrypt + AlgorithmName,
where 
    // TCphr: cipher::BlockSizeUser+ cipher::KeySizeUser + Clone + cipher::KeyInit + cipher::AlgorithmName + cipher::BlockCipherDecrypt + cipher::BlockCipherEncrypt,
    // cipher::Block<TCphr>: Dbl,
    // TCphr::BlockSize: IsLess<U256>,
    // Le<TCphr::BlockSize, U256>: NonZero,
    // <TCphr as cipher::BlockSizeUser>::BlockSize: PartialDiv::<U4>,
    // <<TCphr as cipher::BlockSizeUser>::BlockSize as PartialDiv<U4>>::Output: cipher_old::ArrayLength<u32>,    
    // <TCphr as cipher::BlockSizeUser>::BlockSize: cipher_old::ArrayLength<u8>
    
    TCphr: cipher::KeySizeUser + cipher::BlockSizeUser + cipher::BlockCipherEncrypt + cipher::BlockCipherDecrypt + CmacCipher + cipher::KeyInit,
    //<TCphr as cipher::BlockSizeUser>::BlockSize: cipher_old::ArrayLength<u8>,
    //<TCphr as aead::KeySizeUser>::KeySize: cipher_old::ArrayLength<u8>
{
    fn encrypt_inout_detached(
        &self,
        nonce: &aead::Nonce<Self>,
        associated_data: &[u8],
        mut buffer: cipher::InOutBuf<'_, '_, u8>,
    ) -> aead::Result<aead::Tag<Self>> {
        let mut mac = <cmac::Cmac::<TCphr> as cmac::KeyInit>::new(&self.kbak);
        mac.update ( nonce.as_slice() );
        mac.update ( associated_data );
        mac.update ( buffer.get_in());
         
        let macv = mac.finalize().into_bytes(); 
        let len = buffer.get_out().len();

        
        let encryptor = <cbc::Encryptor::<TCphr> as cbc::cipher::KeyIvInit>::new(&self.kbek, &macv);
        //match encryptor.encrypt_padded_mut::<NoPadding>(confidential_data, confidential_data.len()) {

        match cipher::BlockModeEncrypt::encrypt_padded::<NoPadding>(encryptor, buffer.get_out(), len) {
            Err(_) => return Err(aead::Error),
            Ok(_) => (),
        };

        return Ok(macv);
    }

    fn decrypt_inout_detached(
        &self,
        nonce: &aead::Nonce<Self>,
        associated_data: &[u8],
        mut buffer: cipher::InOutBuf<'_, '_, u8>,
        tag: &aead::Tag<Self>,
    ) -> aead::Result<()> {
        let decryptor = <cbc::Decryptor::<TCphr> as cbc::cipher::KeyIvInit>::new(&self.kbek, tag /*Array::from_slice(tag.as_slice())*/);
     
        println! ( "iv {:02X?}", tag);
        println! ( "kbek {:02X?}", self.kbek);
        println!( "ct {:02X?}", buffer.get_out());

        //match decryptor.decrypt_padded_mut::<NoPadding>( confidential_data) {
        match cipher::BlockModeDecrypt::decrypt_padded::<NoPadding>(decryptor, buffer.get_out() ) {
            Err(_) => return Err(aead::Error),
            Ok(_) => ()
        }

        println!( "pt {:02X?}", buffer.get_out());

        let mut mac = <cmac::Cmac::<TCphr> as cmac::KeyInit>::new(&self.kbak);

        println! ( "kbak {:02X?}", self.kbak);
        
        mac.update ( nonce.as_slice() );
        mac.update ( associated_data );
        mac.update ( buffer.get_out() );

        // println! ( "nonce {:02X?}", nonce.as_slice());
        // println! ( "associated_data {:02X?}", associated_data);
        // println! ( "buffer {:02X?}", buffer.get_out());
        
        match mac.verify ( tag ) {
            Err(_) => return Err(aead::Error),
            Ok(_) => return Ok(())
        }
    }
}








/// Cryptographic operations for KeyBlocks using CTR mode for encryption and C_MAC for authentication.
/// Encryption and authentication keys are derived from the key block protection key using CMAC as a one-way function
/// Used in Key Block versions E
pub struct KeyBlockCrypto3 <TCphr: cipher::KeySizeUser> 
{
    kbak: Array::<u8, TCphr::KeySize>,
    kbek: Array::<u8, TCphr::KeySize>,
}
// impl<TCphr> AeadCore for KeyBlockCrypto3<TCphr>
// where TCphr: cipher::KeySizeUser + cipher::BlockSizeUser,
// <TCphr as cipher::BlockSizeUser>::BlockSize: cipher_old::ArrayLength<u8>
// {
//     type NonceSize = U16;
//     type TagSize = TCphr::BlockSize;
//     type CiphertextOverhead = U1;
// }

impl<TCphr> aead::AeadCore for KeyBlockCrypto3<TCphr>
where TCphr: cipher::KeySizeUser + cipher::BlockSizeUser,
//<TCphr as cipher::BlockSizeUser>::BlockSize: cipher_old::ArrayLength<u8>
{
    type NonceSize = U16;
    type TagSize = TCphr::BlockSize;
    
    const TAG_POSITION: aead::TagPosition = aead::TagPosition::Postfix;
    //type CiphertextOverhead = U1;
    
}

impl<TCphr> BlockAligned for KeyBlockCrypto3<TCphr>
where TCphr: cipher::KeySizeUser + cipher::BlockSizeUser,
//<TCphr as cipher::BlockSizeUser>::BlockSize: cipher_old::ArrayLength<u8>
{
    const IS_BLOCK_ALIGNED: bool = false;
}
// impl<TCphr> cipher_old::KeySizeUser for KeyBlockCrypto3<TCphr>
// where TCphr: cipher::KeySizeUser, // + cipher::BlockSizeUser,
//     <TCphr as aead::KeySizeUser>::KeySize: cipher_old::ArrayLength<u8>
// {
//     type KeySize = TCphr::KeySize;
// }
impl<TCphr> cipher::KeySizeUser for KeyBlockCrypto3<TCphr>
where TCphr: cipher::KeySizeUser, // + cipher::BlockSizeUser,
    //<TCphr as aead::KeySizeUser>::KeySize: cipher_old::ArrayLength<u8>
{
    type KeySize = TCphr::KeySize;
}

// impl<TCphr> cipher_old::BlockSizeUser for KeyBlockCrypto3<TCphr>
// where TCphr: cipher::KeySizeUser + cipher::BlockSizeUser,
//     <TCphr as cipher::BlockSizeUser>::BlockSize: cipher_old::ArrayLength<u8>
// {
//     type BlockSize = TCphr::BlockSize;
// }
impl<TCphr> cipher::BlockSizeUser for KeyBlockCrypto3<TCphr>
where TCphr: cipher::KeySizeUser + cipher::BlockSizeUser,
    //<TCphr as cipher::BlockSizeUser>::BlockSize: cipher_old::ArrayLength<u8>
{
    type BlockSize = TCphr::BlockSize;
}

// impl<TCphr> cipher_old::KeyInit for KeyBlockCrypto3<TCphr>
// //where TCphr: BlockSizeUser + KeySizeUser + BlockCipher + Clone + BlockEncrypt + KeyInit + BlockDecrypt + AlgorithmName,
// where 
//     // TCphr: cipher::BlockSizeUser + cipher::KeySizeUser + Clone + cipher::KeyInit + cipher::AlgorithmName,
//     // <TCphr as aead::KeySizeUser>::KeySize: cipher_old::ArrayLength<u8>,
//     // KeyBlockCrypto3<TCphr>: cipher::KeySizeUser,
//     // cipher::Block<TCphr>: Dbl,
//     // TCphr::BlockSize: IsLess<U256>,
//     // Le<TCphr::BlockSize, U256>: NonZero,
//     // <TCphr as cipher::BlockSizeUser>::BlockSize: PartialDiv::<U4>,
//     // <<TCphr as cipher::BlockSizeUser>::BlockSize as PartialDiv<U4>>::Output: cipher_old::ArrayLength<u32>,
//     // //KeyBlockCrypto3<TCphr>: cipher::KeySizeUser

//     TCphr: cipher::KeySizeUser + cipher::BlockSizeUser + cipher::BlockCipherEncrypt + CmacCipher + cipher::KeyInit,
//     <TCphr as aead::KeySizeUser>::KeySize: cipher_old::ArrayLength<u8>,

// {
//     fn new(key: &aead_old::Key<Self>) -> Self {
//         let kbpk_alg = KeyBlockCrypto2::<TCphr>::get_kbpk_algorithm2();
//         let kbak = KeyBlockCrypto2::<TCphr>::derive_key(&key, kbpk_alg, KeyUsageIndicatorForKeyDerivation::MAC);
//         let kbek =KeyBlockCrypto2::<TCphr>::derive_key(&key, kbpk_alg, KeyUsageIndicatorForKeyDerivation::EncryptionCTR);
//         Self { kbak: Array::from_slice(&kbak).clone(), kbek: Array::from_slice(&kbek).clone() }
//     }
// }
impl<TCphr> cipher::KeyInit for KeyBlockCrypto3<TCphr>
//where TCphr: BlockSizeUser + KeySizeUser + BlockCipher + Clone + BlockEncrypt + KeyInit + BlockDecrypt + AlgorithmName,
where 
    // TCphr: cipher::BlockSizeUser + cipher::KeySizeUser + Clone + cipher::KeyInit + cipher::AlgorithmName,
    // <TCphr as aead::KeySizeUser>::KeySize: cipher_old::ArrayLength<u8>,
    // KeyBlockCrypto3<TCphr>: cipher::KeySizeUser,
    // cipher::Block<TCphr>: Dbl,
    // TCphr::BlockSize: IsLess<U256>,
    // Le<TCphr::BlockSize, U256>: NonZero,
    // <TCphr as cipher::BlockSizeUser>::BlockSize: PartialDiv::<U4>,
    // <<TCphr as cipher::BlockSizeUser>::BlockSize as PartialDiv<U4>>::Output: cipher_old::ArrayLength<u32>,
    // //KeyBlockCrypto3<TCphr>: cipher::KeySizeUser

    TCphr: cipher::KeySizeUser + cipher::BlockSizeUser + cipher::BlockCipherEncrypt + CmacCipher + cipher::KeyInit,
    //<TCphr as aead::KeySizeUser>::KeySize: cipher_old::ArrayLength<u8>,

{
    fn new(key: &aead::Key<Self>) -> Self {
        //<Self as cipher_old::KeyInit>::new( GenericArray::from_slice(&key) )
        let kbpk_alg = KeyBlockCrypto2::<TCphr>::get_kbpk_algorithm2();
        let kbak = KeyBlockCrypto2::<TCphr>::derive_key(&key, kbpk_alg, KeyUsageIndicatorForKeyDerivation::MAC);
        let kbek =KeyBlockCrypto2::<TCphr>::derive_key(&key, kbpk_alg, KeyUsageIndicatorForKeyDerivation::EncryptionCTR);
        Self { kbak, kbek }
    }
}


// impl<TCphr> AeadInPlace for KeyBlockCrypto3<TCphr>
// //where TCphr: BlockSizeUser+ KeySizeUser + BlockCipher + Clone + BlockEncrypt + KeyInit + BlockDecrypt + AlgorithmName,
// where 
//     //TCphr: cipher::KeySizeUser + cipher::BlockSizeUser + cipher::BlockCipherEncrypt,
//     //<TCphr as aead::KeySizeUser>::KeySize: cipher_old::ArrayLength<u8>,

//     // For Nonce and Tag
//     <TCphr as cipher::BlockSizeUser>::BlockSize: cipher_old::ArrayLength<u8>,
//     // cipher::Array<u8, <TCphr as cipher::BlockSizeUser>::BlockSize>: dbl::Dbl,
//     // <TCphr as cipher::BlockSizeUser>::BlockSize: cipher::typenum::Integer,

//     // For CTR mode
//     TCphr: ctr::cipher::KeyInit + cipher::BlockCipherEncrypt,
//     TCphr::BlockSize: cmac::digest::block_buffer::BlockSizes,

//     // TCphr: cipher::KeySizeUser + cipher::BlockSizeUser + cipher::BlockCipherEncrypt + CmacCipher + cipher::KeyInit,
//     // <TCphr as cbc_mac::SmallBlockSizeUser>::_BlockSize: cipher::typenum::Integer,
//     // <TCphr as cbc_mac::SmallBlockSizeUser>::_BlockSize: std::ops::Rem<UInt<UInt<UInt<UTerm, B1>, B0>, B0>>,
//     // <TCphr as cbc_mac::SmallBlockSizeUser>::_BlockSize: std::ops::Div<UInt<UInt<UInt<UTerm, B1>, B0>, B0>>,
//     // <<TCphr as cbc_mac::SmallBlockSizeUser>::_BlockSize as std::ops::Div<UInt<UInt<UInt<UTerm, B1>, B0>, B0>>>::Output: kems::ArraySize,
//     // cipher::StreamCipherCoreWrapper<ctr::CtrCore<TCphr, ctr::flavors::Ctr32BE>>: cipher::KeyIvInit,
//     //ctr::Ctr32BE::<TCphr>: ctr::cipher::KeyIvInit,

//     // For CMAC
//     TCphr: CmacCipher + cipher::KeyInit,
//     // <TCphr as cbc_mac::SmallBlockSizeUser>::_BlockSize: std::ops::Div<UInt<UInt<UInt<UTerm, B1>, B0>, B0>>,
//     // <TCphr as cbc_mac::SmallBlockSizeUser>::_BlockSize: std::ops::Rem<UInt<UInt<UInt<UTerm, B1>, B0>, B0>> 
//     //TCphr::BlockSize: ctr::BlockSizes,
//     //<TCphr as cipher::BlockSizeUser>::BlockSize: IsLess<U256>,

//     //Le<<TCphr as cipher::BlockSizeUser>::BlockSize, U256>: NonZero
    
//     //CoreWrapper<cmac::CmacCore<TCphr>>: cipher::KeySizeUser,
//     // TCphr: cipher::BlockSizeUser+ cipher::KeySizeUser + Clone + cipher::KeyInit + cipher::AlgorithmName,
//     // cipher::Block<TCphr>: dbl::Dbl,
//     // TCphr::BlockSize: IsLess<U256>,
//     // Le<TCphr::BlockSize, U256>: NonZero,
//     // <TCphr as cipher::BlockSizeUser>::BlockSize: PartialDiv::<U4>,
//     // <<TCphr as cipher::BlockSizeUser>::BlockSize as PartialDiv<U4>>::Output: cipher_old::ArrayLength<u32>,
// {
//     fn encrypt_in_place_detached( &self, nonce: &aead_old::Nonce<Self>, associated_data: &[u8],confidential_data: &mut [u8] ) -> aead_old::Result<aead_old::Tag<Self>> {
//         let mut mac = <cmac::Cmac::<TCphr> as aead::KeyInit>::new_from_slice(&self.kbak).unwrap();
    
//         mac.update ( nonce.as_slice() );
//         mac.update ( associated_data );
//         mac.update ( confidential_data);
         
//         let macv = mac.finalize().into_bytes(); 

//         let mut decryptor2 = <ctr::Ctr32BE::<Aes128> as ctr::cipher::KeyIvInit>::new_from_slices(&self.kbek, &macv).unwrap();
//         //let mut decryptor2 = <ctr::Ctr32BE::<TCphr> as ctr::cipher::KeyIvInit>::new_from_slices(&self.kbek, &macv);
//         decryptor2.apply_keystream(confidential_data);


//         return Ok(GenericArray::from_slice(&macv).clone());
//     }

//     fn decrypt_in_place_detached( &self, nonce: &aead_old::Nonce<Self>, associated_data: &[u8], confidential_data: &mut [u8], macv: &aead_old::Tag<Self> ) -> aead_old::Result<()> {
//         let mut decryptor2 = <ctr::Ctr32BE::<Aes128> as ctr::cipher::KeyIvInit>::new_from_slices(&self.kbek, &macv).unwrap();
//         //let mut decryptor2 = <ctr::Ctr32BE::<TCphr> as ctr::cipher::KeyIvInit>::new_from_slices(&self.kbek, &macv);
//         decryptor2.apply_keystream(confidential_data);

//         let mut mac = <cmac::Cmac::<TCphr> as aead::KeyInit>::new_from_slice(&self.kbak).unwrap();
    
//         mac.update ( nonce.as_slice() );
//         mac.update ( associated_data );
//         mac.update ( confidential_data );
        
//         match mac.verify ( Array::from_slice(&macv) ) {
//             Err(_) => return Err(aead_old::Error),
//             Ok(_) => return Ok(())
//         }
//     }
// }





impl<TCphr> aead::AeadInOut for KeyBlockCrypto3<TCphr>
    where //<TCphr as cipher::BlockSizeUser>::BlockSize: cipher_old::ArrayLength<u8>,
    TCphr: ctr::cipher::KeyInit + cipher::BlockCipherEncrypt,
    TCphr::BlockSize: cmac::digest::block_buffer::BlockSizes,
    // For CMAC
    TCphr: CmacCipher + cipher::KeyInit,
    //cipher::StreamCipherCoreWrapper<ctr::CtrCore<TCphr, ctr::flavors::Ctr32BE>>: cipher::KeyIvInit,
{
    fn encrypt_inout_detached(
        &self,
        nonce: &aead::Nonce<Self>,
        associated_data: &[u8],
        mut buffer: cipher::InOutBuf<'_, '_, u8>,
    ) -> aead::Result<aead::Tag<Self>> {
         let mut mac = <cmac::Cmac::<TCphr> as aead::KeyInit>::new_from_slice(&self.kbak).unwrap();
    
        mac.update ( nonce.as_slice() );
        mac.update ( associated_data );
        mac.update ( buffer.get_in());
            
        let macv = mac.finalize().into_bytes(); 

        let mut decryptor2 = <ctr::Ctr32BE::<aes::Aes256> as ctr::cipher::KeyIvInit>::new_from_slices(&self.kbek, &macv).unwrap();
        //let mut decryptor2 = <ctr::Ctr32BE::<TCphr> as ctr::cipher::KeyIvInit>::new_from_slices(&self.kbek, &macv).unwrap();
        //let mut decryptor2 = <ctr::Ctr32BE::<TCphr> as ctr::cipher::KeyIvInit>::new_from_slices(&self.kbek, &macv);
        decryptor2.apply_keystream(buffer.get_out());

        return Ok(macv);
    }

    fn decrypt_inout_detached(
        &self,
        nonce: &aead::Nonce<Self>,
        associated_data: &[u8],
        mut buffer: cipher::InOutBuf<'_, '_, u8>,
        tag: &aead::Tag<Self>,
    ) -> aead::Result<()> {
        let mut decryptor2 = <ctr::Ctr32BE::<aes::Aes256> as ctr::cipher::KeyIvInit>::new_from_slices(&self.kbek, &tag).unwrap();
        //let mut decryptor2 = <ctr::Ctr32BE::<TCphr> as ctr::cipher::KeyIvInit>::new_from_slices(&self.kbek, &macv);
        decryptor2.apply_keystream(buffer.get_out());

        let mut mac = <cmac::Cmac::<TCphr> as aead::KeyInit>::new_from_slice(&self.kbak).unwrap();
    
        mac.update ( nonce.as_slice() );
        mac.update ( associated_data );
        mac.update ( buffer.get_out() );
        
        match mac.verify ( tag ) {
            Err(_) => return Err(aead::Error),
            Ok(_) => return Ok(())
        }
    }
}

