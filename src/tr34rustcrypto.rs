use crate::tr34::{TR34Decrypt, TR34VerifyContent};
use aead::KeyInit;
use aead::consts::{U32};
use aes::Aes256;
use aes_kw::AesKw;
use cms::kemri::{CmsOriForKemOtherInfo, ID_ORI_KEM, KemRecipientInfo};
use cms::{content_info::CmsVersion};
use der::oid::db::fips204::ID_ML_DSA_65;
use der::{Encode};
use der::oid::{ObjectIdentifier, db::{rfc5911::{ID_AES_256_WRAP}, rfc5912::{ID_SHA_256}, fips203::ID_ALG_ML_KEM_768}};
use kdfs::{Kdf, rfc5869_hkdf::Hkdf};
use kems::{Decapsulate};
use ml_dsa::{MlDsa65, signature::Verifier };
use ml_kem::{MlKem768, KemCore};
use rsa::pkcs8::spki::{AlgorithmIdentifier, AlgorithmIdentifierOwned};
use sha2::Sha256;


pub struct TR34DecryptRustCrypto //<FuncGetPrivKey> 
    //where FuncGetPrivKey: Fn(&cms::cert::IssuerAndSerialNumber)->openssl::pkey::PKey<openssl::pkey::Private>
{
    //get_priv_key: FuncGetPrivKey,
    pub priv_key: <MlKem768 as KemCore>::DecapsulationKey,
}

//pub const ID_ORI_KEM : ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.13.3");
pub const ID_ALG_HKDF_SHA_256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.3.28");

// #[derive(Clone, Debug, Eq, PartialEq, Sequence)]
// pub struct KemRecipientInfo {
//    pub version: CmsVersion,  //-- always set to 0
//    pub rid: RecipientIdentifier,
//    pub kem: AlgorithmIdentifier<Any>, //KEMAlgorithmIdentifier,
//    pub kemct: OctetString, // OCTET STRING,
//    pub kdf: AlgorithmIdentifier<Any>, //KeyDerivationAlgorithmIdentifier,
//    pub kek_length: u16, // INTEGER (1..65535),
//    #[asn1(context_specific = "0", tag_mode="EXPLICIT", optional="true")]
//    pub ukm: /* [0] EXPLICIT*/ Option<Any>, //UserKeyingMaterial, // OPTIONAL,
//    pub wrap: AlgorithmIdentifier<Any>, //KeyEncryptionAlgorithmIdentifier,
//    pub encrypted_key: OctetString, //EncryptedKey 
// }

// #[derive(Clone, Debug, Eq, PartialEq, Sequence)]
// pub struct CmsOriForKemOtherInfo {
//     pub wrap: AlgorithmIdentifier<Any>, //KeyEncryptionAlgorithmIdentifier,
//     pub kek_length: u16, //INTEGER (1..65535),
//     #[asn1(context_specific="0", tag_mode="EXPLICIT", optional="true")]
//     pub ukm: Option<Any>, // [0] EXPLICIT UserKeyingMaterial OPTIONAL }
// }

//impl<F> TR34Decrypt for TR34DecryptRustCrypto::<F> 
impl TR34Decrypt for TR34DecryptRustCrypto
    //where F: Fn(&cms::cert::IssuerAndSerialNumber)->openssl::pkey::PKey<openssl::pkey::Private>
{
    fn decrypt_cek ( &self, recip: &cms::enveloped_data::RecipientInfo ) -> Result<Vec<u8>, crate::tr34::Error> {
        match recip {
            cms::enveloped_data::RecipientInfo::Ktri(_key_trans_recipient_info) => todo!(),
            cms::enveloped_data::RecipientInfo::Kari(_key_agree_recipient_info) => todo!(),
            cms::enveloped_data::RecipientInfo::Kekri(_kek_recipient_info) => todo!(),
            cms::enveloped_data::RecipientInfo::Pwri(_password_recipient_info) => todo!(),
            cms::enveloped_data::RecipientInfo::Ori(other_recipient_info) => {
                assert_eq!(other_recipient_info.ori_type, ID_ORI_KEM);
                let ori = other_recipient_info.ori_value.decode_as::<KemRecipientInfo>().unwrap();
                assert_eq!(ori.version, CmsVersion::V0);
                assert_eq!(ori.kem, AlgorithmIdentifier{oid: ID_ALG_ML_KEM_768, parameters: None});
                assert_eq!(ori.kdf, AlgorithmIdentifier{oid: ID_ALG_HKDF_SHA_256, parameters: None});
                assert_eq!(ori.wrap, AlgorithmIdentifier{oid: ID_AES_256_WRAP, parameters: None});
                assert_eq!(ori.ukm, None);
                assert_eq!(ori.kek_length, 32);
                let encapsulated_key = ori.kem_ct.as_bytes();
                assert_eq!(encapsulated_key.len(), 1088);
                let wrapped_key = ori.encrypted_key.as_bytes();
                assert_eq!(wrapped_key.len(), 32+8);
                let shared_secret = self.priv_key.decapsulate(encapsulated_key.try_into().unwrap()).unwrap();

                let cms_ori_for_kem_other_info = CmsOriForKemOtherInfo{ wrap: ori.wrap, kek_length: ori.kek_length, ukm: ori.ukm };

                let kek = Hkdf::<Sha256>::derive_secret_other::<U32>(&shared_secret, &cms_ori_for_kem_other_info.to_der().unwrap()).unwrap();
                let kek2 = <AesKw::<Aes256> as KeyInit>::new_from_slice(&kek).unwrap();
                let cek = kek2.unwrap_fixed_key::<U32>(wrapped_key.try_into().unwrap()).unwrap();
                return Ok(cek.to_vec())
               },
        }
        //let result = self.priv_key.decapsulate();
        //todo!()
    }

    fn decrypt_content ( encrypted_content: &cms::enveloped_data::EncryptedContentInfo, mut cek: &[u8] ) -> Result<Vec<u8>,crate::tr34::Error> {
        assert! ( encrypted_content.content_type == der::oid::db::rfc5911::ID_DATA);
        let cipher = match encrypted_content.content_enc_alg.oid 
        {
            der::oid::db::rfc5911::ID_AES_256_CBC => openssl::symm::Cipher::aes_256_cbc(),
            der::oid::db::rfc5911::DES_EDE_3_CBC => openssl::symm::Cipher::des_ede3_cbc(),
            der::oid::db::rfc5911::ID_AES_128_CBC => openssl::symm::Cipher::aes_128_cbc(),
            der::oid::db::rfc5911::ID_AES_192_CBC => openssl::symm::Cipher::aes_192_cbc(),
            _ => return Err(crate::tr34::Error::DecryptionError)
        };

        assert! ( cek.len() == 0 || cek.len() == cipher.key_len() );
        let mut iv = encrypted_content.content_enc_alg.parameters.as_ref().unwrap().value();
        assert! ( Some(iv.len()) == cipher.iv_len() || Some(iv.len()*2) == cipher.iv_len() /*Mistake in the sample, patch here */);

        #[cfg(feature = "hacks")]
        if cek.len() == 0 
        {
            /* default keys to make samples from TR-34 work... */
            cek = if cipher.key_len() == 16 { 
                &hex_literal::hex!("0123456789ABCDEFFEDCBA9876543210")
            } else {
                &hex_literal::hex!("0123456789ABCDEFFEDCBA9876543210FFEEDDCCBBAA9988")
            };
        }
        

        #[cfg(feature = "hacks")]
         if Some(iv.len()) != cipher.iv_len() { 
            iv = &hex_literal::hex!("0123456789ABCDEF0123456789ABCDEF");
        }

        let data_decrypter2 = openssl::symm::decrypt(
            cipher, 
            cek, 
            Some(iv), 
            encrypted_content.encrypted_content.as_ref().unwrap().as_bytes());
        if data_decrypter2.is_ok() {
           return Ok(data_decrypter2.unwrap())
        } else {
            return Err ( crate::tr34::Error::DecryptionError);
        }
    }
}





pub struct TR34VerifyRustCrypto
{
    pub verify_key: ml_dsa::VerifyingKey<MlDsa65>,
    
}

//pub const ID_ML_DSA_65: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");


impl TR34VerifyContent for TR34VerifyRustCrypto
{
    fn verify_content ( &self, content: &[u8], signer_info: &cms::signed_data::SignerInfo  ) -> Result<bool, crate::tr34::Error> {
        assert! ( signer_info.version == cms::content_info::CmsVersion::V1);
        //assert! ( signer_info.sid == cms::signed_data::SignerIdentifier::IssuerAndSerialNumber(get_b_2_2_1_4_kdh_1_id()));
        assert! ( signer_info.digest_alg == AlgorithmIdentifierOwned{oid:ID_SHA_256, parameters:None});
        //assert! ( signer_info.digest_alg.parameters.is_none());

        assert! ( signer_info.signature_algorithm.oid == ID_ML_DSA_65);
        assert! ( signer_info.signature_algorithm.parameters.is_none()
            || signer_info.signature_algorithm.parameters.as_ref().unwrap() == &der::Any::new(der::Tag::Null, [0u8;0]).unwrap());

        //return Ok(verifier.verify_oneshot(signer_info.signature.as_bytes(), message)?);
        let signature = signer_info.signature.as_bytes().try_into().unwrap();
        match self.verify_key.verify(content, &signature)
        {
            Ok(_) => Ok(true),
            Err(_) => Ok(false)
        }
    }
}
