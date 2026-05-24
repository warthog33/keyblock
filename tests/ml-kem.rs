// From https://datatracker.ietf.org/doc/draft-ietf-lamps-cms-kyber/

use aead::{KeyInit, AeadInOut};
use aes::Aes128;
use aes_gcm::AesGcm; //, KeyInit};
use aes_kw::KwAes128;
use cms::cert::x509::{ext::pkix::SubjectKeyIdentifier};
use cms::content_info::CmsVersion;
use cms::enveloped_data::{RecipientIdentifier, RecipientInfo::Ori};
use cms::authenveloped_data::AuthEnvelopedData;
use cms::kemri::ID_ORI_KEM;
use cms::kemri::KemRecipientInfo;
use der::{Choice, Decode, Sequence};
use der::oid::{db::rfc5911::{ID_AES_128_GCM, ID_AES_128_WRAP, ID_CT_AUTH_ENVELOPED_DATA, ID_DATA}, db::fips203::{ID_ALG_ML_KEM_512}};
use der::asn1::OctetString;
use hex_literal::hex;
use kdfs::Kdf;
use kdfs::rfc5869_hkdf::Hkdf;
use keyblock::tr34::TR34Signed;
use keyblock::tr34rustcrypto::{ID_ALG_HKDF_SHA_256, TR34DecryptRustCrypto, TR34VerifyRustCrypto};
use ml_dsa::{MlDsa65, SigningKey, Keypair};
use ml_kem::{KemCore, MlKem512, MlKem768, array::Array, kem::{Decapsulate}};
use rsa::pkcs8::{spki::AlgorithmIdentifier};
use sec1::{consts::{U12, U16}};
use sha2::Sha256;

//const ID_ORI_KEM : ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.13.3");
//pub const KDF_FOR_ML_KEM: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.3.28");




#[derive(Clone, Debug, Eq, PartialEq, Choice)]
enum MlKeyPrivateKeyChoice {
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT")]
    Seed(OctetString),
    ExpandedKey(OctetString),
    //both(Any),
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct GcmParams {
    aes_nonce: OctetString,
    aes_icv_len: u8,
}


#[test]
fn decode_encrypted_cms () 
{
    let _public_key = "-----BEGIN PUBLIC KEY-----\n\
        MIIDMjALBglghkgBZQMEBAEDggMhADmVgV5ZfRBDVc8pqlMzyTJRhp1bzb5IcST2\n\
        Ari2pmwWxHYWSK12XPXYAGtRXpBafwrAdrDGLvoygVPnylcBaZ8TBfHmvG+QsOSb\n\
        aTUSts6ZKouAFt38GmYsfj+WGcvYad13GvMIlszVkYrGy3dGbF53mZbWf/mqvJdQ\n\
        Pyx7fi0ADYZFD7GAfKTKvaRlgloxx4mht6SRqzhydl0yDQtxkg+iE8lAk0Frg7gS\n\
        Tmn2XmLLUADcw3qpoP/3OXDEdy81fSQYnKb1MFVowOI3ajdipoxgXlY8XSCVcuD8\n\
        dTLKKUcpU1VntfxBPF6HktJGRTbMgI+YrddGZPFBVm+QFqkKVBgpqYoEZM5BqLtE\n\
        wtT6PCwglGByjvFKGnxMm5jRIgO0zDUpFgqasteDj3/2tTrgWqMafWRrevpsRZMl\n\
        JqPDdVYZvplMIRwqMcBbNEeDbLIVC+GCna5rBMVTXP9Ubjkrp5dBFyD5JPSQpaxU\n\
        lfITVtVQt4KmTBaItrZVvMeEIZekNML2Vjtbfwmni8xIgjJ4NWHRb0y6tnVUAAUH\n\
        gVcMZmBLgXrRJSKUc26LAYYaS1p0UZuLb+UUiaUHI5Llh2JscTd2V10zgGocjicy\n\
        r5fCaA9RZmMxxOuLvAQxxPloMtrxs8RVKPuhU/bHixwZhwKUfM0zdyekb7U7oR3l\n\
        y0GRNGhZUWy2rXJADzzyCbI2rvNaWArIfrPjD6/WaXPKin3SZ1r0H3oXthQzzRr4\n\
        D3cIhp9mVIhJeYCxrBCgzctjagDthoGzXkKRJMqANQcluF+DperDpKPMFgCQPmUp\n\
        NWC5szblrw1SnawaBIEZMCy3qbzBELlIUb8CEX8ZncSFqFK3Rz8JuDGmgx1bVMC3\n\
        kNIlz2u5LZRiomzbM92lEjx6rw4moLg2Ve6ii/OoB0clAY/WuuS2Ac9huqtxp6PT\n\
        UZejQ+dLSicsEl1UCJZCbYW3lY07OKa6mH7DciXHtEzbEt3kU5tKsII2NoPwS/eg\n\
        nMXEHf6DChsWLgsyQzQ2LwhKFEZ3IzRLrdAA+NjFN8SPmY8FMHzr0e3guBw7xZoG\n\
        WhttY7Js\n\
        -----END PUBLIC KEY-----";

    //Bob's ML-KEM-512 public key has the following key identifier:
    //   599788C37AED400EE405D1B2A3366AB17D824A51

   //Alice generates a shared secret and ciphertext using Bob's ML-KEM-512
   //public key:

   //Shared secret:

   //7DF12D412AE299A24FDE6D7C3BB8E3194C80AD3C733DCF2775E09FE8BEDB86D8

   let _ciphertext = hex!("
        3EA40FC6CA090E2C8AF76E2727AB38E0652D9515986FE186827FE84E596E421B
        85FD459CC78997372C9DE31D191B39C1D5A3EB6DDB56AADEDE765CC390FDBBC2
        F88CB175681D4201B81CCDFCB24FEF13AF2F5A1ABCF8D8AF384F02A010A6E919
        F1987A5E9B1C0E2D3F07F58A9FA539CE86CC149910A1692C0CA4CE0ECE4EEED2
        E6699CB976332452DE4A2EB5CA61F7B081330C34798EF712A24E59C33CEA1F1F
        9E6D4FBF3743A38467430011336F62D870792B866BEFCD1D1B365BED1952673D
        3A5B0C20B386B4EFD1CF63FD376BD47CCC46AC4DD8EC66B047C4C95ACFF1CFD0
        28A419B002FDA1B617CBA61D2E91CFE8FFFBCB8FFD4D5F6AD8B158C219E36DC5
        1405DC0C0B234979AC658E72BDDF1B6773B96B2AE3E4D07BE86048040C016743
        6FA839E7529B00CC9AB55A2F25DB63CC9F557594E691C11E553D4A3EBC760F5F
        19E5FE144838B4C7D1591DA9B5D467494FD9CAC52CC5504060399DBDB72298EB
        9A4C017B00786FDC7D9D7AA57ADBB8B61C34DE1E288B2AB728171DCE143CD169
        53F984C1AED559E56BAA0CE658D32CCE42F4407504CD7A579AD0EF9B77135EAA
        39B6F93A3A2E5997807F06361C83F4E67F8E3F9CF68316011514F5D85A181CEA
        D714CD4940E4EBAC01D66528DA32F89CEA0428E8EBCADCF8AA188C9F62E85B19
        57655B7FE2B8D7973B7A7226B66D93BF7B232F3DCF653C84B4ECF1A9920DB194
        9AD750B546A5552A20E54909719B8C0C07056FCB7E574AD2A32EC95001DDE844
        81BE77D039ED5BF74262ECF3981F1B00D3366A9C2E061C47E241A061C6249560
        D2B8446A480C38C28BA989D9F68ADC4BBAF2A20B47E4923128C72342D597FDA2
        59DE0B83C2056D6B77E799B319324AA50B1D659C2A56029B7453C5F3BA5243D9
        FA749D917C40D9D101E453BC8B10E42A7C089323C026F783E100B9FA6E701442
        4DA6FA3792BC957EE8219D016B773F28FEDCC962A485ABAFFEC023281971E29A
        A689839ECFD2619E92287CD230DB26A2507CC500EB1C7A5293B5FE917AE29BF1
        AD350124F8A311635214B411DB9F67D3B85BD715018537EA45B41F41B4C66051");

   //Alice encodes the CMSORIforKEMOtherInfo:

   let cms_ori_for_kem_other_info = hex!("3010300B0609608648016503040105020110");

//    Alice derives the key-encryption key from the shared secret and
//    CMSORIforKEMOtherInfo using HKDF with SHA-256:

   let _kek = hex!("CF453A3E2BAE0A78701B8206C185A008");

   //Alice randomly generates a 128-bit content-encryption key:

   let _cek = hex!("C5153005588269A0A59F3C01943FDD56");

//    Alice uses AES-128-KEYWRAP to encrypt the content-encryption key with
//    the key-encryption key:

   let _wrapped_cek = hex!("C050E4392F9C14DD0AC2220203F317D701F94F9DD92778F5");

//    Alice encrypts the padded content using AES-128-GCM with the content-
//    encryption key and encodes the AuthEnvelopedData (using
//    KEMRecipientInfo) and ContentInfo, and then sends the result to Bob.

//    The Base64-encoded result is:

   let cms = "-----BEGIN CMS-----\n\
        MIID4gYLKoZIhvcNAQkQARegggPRMIIDzQIBADGCA3ikggN0BgsqhkiG9w0BCRAN\n\
        AzCCA2MCAQCAFFmXiMN67UAO5AXRsqM2arF9gkpRMAsGCWCGSAFlAwQEAQSCAwA+\n\
        pA/GygkOLIr3bicnqzjgZS2VFZhv4YaCf+hOWW5CG4X9RZzHiZc3LJ3jHRkbOcHV\n\
        o+tt21aq3t52XMOQ/bvC+IyxdWgdQgG4HM38sk/vE68vWhq8+NivOE8CoBCm6Rnx\n\
        mHpemxwOLT8H9YqfpTnOhswUmRChaSwMpM4Ozk7u0uZpnLl2MyRS3koutcph97CB\n\
        Mww0eY73EqJOWcM86h8fnm1PvzdDo4RnQwARM29i2HB5K4Zr780dGzZb7RlSZz06\n\
        Wwwgs4a079HPY/03a9R8zEasTdjsZrBHxMlaz/HP0CikGbAC/aG2F8umHS6Rz+j/\n\
        +8uP/U1fatixWMIZ423FFAXcDAsjSXmsZY5yvd8bZ3O5ayrj5NB76GBIBAwBZ0Nv\n\
        qDnnUpsAzJq1Wi8l22PMn1V1lOaRwR5VPUo+vHYPXxnl/hRIOLTH0VkdqbXUZ0lP\n\
        2crFLMVQQGA5nb23IpjrmkwBewB4b9x9nXqletu4thw03h4oiyq3KBcdzhQ80WlT\n\
        +YTBrtVZ5WuqDOZY0yzOQvRAdQTNelea0O+bdxNeqjm2+To6LlmXgH8GNhyD9OZ/\n\
        jj+c9oMWARUU9dhaGBzq1xTNSUDk66wB1mUo2jL4nOoEKOjrytz4qhiMn2LoWxlX\n\
        ZVt/4rjXlzt6cia2bZO/eyMvPc9lPIS07PGpkg2xlJrXULVGpVUqIOVJCXGbjAwH\n\
        BW/LfldK0qMuyVAB3ehEgb530DntW/dCYuzzmB8bANM2apwuBhxH4kGgYcYklWDS\n\
        uERqSAw4woupidn2itxLuvKiC0fkkjEoxyNC1Zf9olneC4PCBW1rd+eZsxkySqUL\n\
        HWWcKlYCm3RTxfO6UkPZ+nSdkXxA2dEB5FO8ixDkKnwIkyPAJveD4QC5+m5wFEJN\n\
        pvo3kryVfughnQFrdz8o/tzJYqSFq6/+wCMoGXHimqaJg57P0mGekih80jDbJqJQ\n\
        fMUA6xx6UpO1/pF64pvxrTUBJPijEWNSFLQR259n07hb1xUBhTfqRbQfQbTGYFEw\n\
        DQYLKoZIhvcNAQkQAxwCARAwCwYJYIZIAWUDBAEFBBjAUOQ5L5wU3QrCIgID8xfX\n\
        AflPndknePUwOgYJKoZIhvcNAQcBMB4GCWCGSAFlAwQBBjARBAxcpXRouBvwO42n\n\
        GGwCARCADZTIaJqZ0sOOGS+muggEEFzxeGxXx0ArVPyTwwpKRTM=\n\
        -----END CMS-----";

   let private_key = "-----BEGIN PRIVATE KEY-----\n\
        MFQCAQAwCwYJYIZIAWUDBAQBBEKAQAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZ\n\
        GhscHR4fICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=\n\
        -----END PRIVATE KEY-----";

    let private_key2 = pem::parse(private_key).unwrap();

    //let x = <ml_dsa::pkcs8::PrivateKeyInfo as der::DecodeValue>::new(algorithm, private_key);

    let private_key3 = ml_dsa::pkcs8::PrivateKeyInfoRef::from_der(private_key2.contents()).unwrap();
    let private_key4 = MlKeyPrivateKeyChoice::from_der(private_key3.private_key.as_bytes()).unwrap();
    let MlKeyPrivateKeyChoice::Seed(private_key5) = private_key4 else { panic!( "Unhandled enum")};
    println! ( "pp={:02X?}", private_key5);
    assert_eq!(private_key5.as_bytes().len(), 64);
    let (ml_kem_private, _ml_kem_public) = MlKem512::generate_deterministic(private_key5.as_bytes()[0..32].try_into().unwrap(), private_key5.as_bytes()[32..64].try_into().unwrap());
    //let ml_kem_private = MlKem512::from_seed(private_key5.as_bytes().try_into().unwrap()).0;


    let pem = pem::parse(cms).unwrap();
    let cms = cms::content_info::ContentInfo::from_der(pem.contents()).unwrap();
    println! ( "cms_len={}", pem.contents().len());

    assert_eq!(cms.content_type, ID_CT_AUTH_ENVELOPED_DATA);

    let auth_enveloped_data = cms.content.decode_as::<AuthEnvelopedData>().unwrap();

    assert_eq!(auth_enveloped_data.version, CmsVersion::V0);
    assert_eq!(auth_enveloped_data.originator_info, None);
    //assert_eq!(auth_enveloped_data.protected_attrs, None);
    assert_eq!(auth_enveloped_data.auth_attrs, None);
    assert_eq!(auth_enveloped_data.unauth_attrs, None);
    let mac = auth_enveloped_data.mac.as_bytes();
    assert_eq!(mac.len(), 16 );

    assert_eq!(auth_enveloped_data.recip_infos.0.len(), 1);
    let recip = auth_enveloped_data.recip_infos.0.get(0).unwrap();
    let Ori(other_recipient_info) = recip else { panic! ( "Unhandled case")};

    assert_eq!(other_recipient_info.ori_type, ID_ORI_KEM);
    let ori = other_recipient_info.ori_value.decode_as::<KemRecipientInfo>().unwrap();

    assert_eq!(ori.version, CmsVersion::V0);
    assert_eq!(ori.kem, AlgorithmIdentifier{oid: ID_ALG_ML_KEM_512, parameters: None});
    //assert_eq!(ori.kem, MlKem512::ALGORITHM_IDENTIFEIR); // Reenable when we can use newer version of ML-KEM
    assert_eq!(ori.kdf, AlgorithmIdentifier{oid: ID_ALG_HKDF_SHA_256, parameters: None});
    assert_eq!(ori.wrap, AlgorithmIdentifier{oid: ID_AES_128_WRAP, parameters: None});
    assert_eq!(ori.ukm, None);
    assert_eq!(ori.kek_length, 16);
   //let id = OctetString::new(hex!("599788C37AED400EE405D1B2A3366AB17D824A51")).unwrap();
    let subject_key_identifier = SubjectKeyIdentifier(OctetString::new(hex!("599788C37AED400EE405D1B2A3366AB17D824A51")).unwrap());
    assert_eq!(ori.rid, RecipientIdentifier::SubjectKeyIdentifier(subject_key_identifier));
    let wrapped_key = ori.encrypted_key.as_bytes();
    assert_eq!(wrapped_key.len(), 16+8);
    let encapsulated_key = ori.kem_ct.as_bytes();
    assert_eq!(encapsulated_key.len(), 768);

    let shared_secret = ml_kem_private.decapsulate(encapsulated_key.try_into().unwrap()).unwrap();

    let kek = Hkdf::<Sha256>::derive_secret_other::<U16>(&shared_secret, &cms_ori_for_kem_other_info).unwrap();
    //let kek2 = KwAes128::new_from_slice(&kek);
    let kek2 = <KwAes128 as aes_kw::KeyInit>::new_from_slice(&kek).unwrap();
    //let kek2 = <AesKw::<aes2::Aes128> as aes_kw::KeyInit>::new_from_slice(&kek).unwrap();
    
    //let kek2 = aes_kw::AesKw::<aes2::Aes128>::new_from_slice(&kek[0..16]).unwrap();
    let cek = kek2.unwrap_fixed_key::<U16>(wrapped_key.try_into().unwrap()).unwrap();

    let encrypted_data = auth_enveloped_data.auth_encrypted_content_info;
    assert_eq!(encrypted_data.content_type, ID_DATA);

    //let iv =     hex!("040C5CA57468B81BF03B8DA7186C020110");
    // let iv = hex!("5CA57468B81BF03B8DA7186C");
    // let gcmparams = GcmParams{aes_icv_len:16, aes_nonce:OctetString::new(iv).unwrap()};

    //assert_eq!(encrypted_data.content_enc_alg, AlgorithmIdentifier{oid: ID_AES_128_GCM, parameters: Some(Any::encode_from(&gcmparams).unwrap())});
    assert_eq!(encrypted_data.content_enc_alg.oid, ID_AES_128_GCM );

    let gcm_params = encrypted_data.content_enc_alg.parameters.unwrap().decode_as::<GcmParams>().unwrap();
    assert_eq!( gcm_params.aes_icv_len, 16 );
    assert_eq!( gcm_params.aes_nonce, OctetString::new(hex!("5CA57468B81BF03B8DA7186C")).unwrap());

    let decryptor = AesGcm::<Aes128,U12>::new_from_slice(&cek).unwrap();
    let mut buf = encrypted_data.encrypted_content.unwrap().as_bytes().to_vec();
    //let mut buf2 = buf.clone();
    //buf.extend_from_slice(mac);
    //decryptor.decrypt_in_place(&iv.into(), &[], &mut buf).unwrap();
    
    decryptor.decrypt_inout_detached(&gcm_params.aes_nonce.as_bytes().try_into().unwrap(), &[], buf.as_mut_slice().into(), &aead::array::Array::try_from(mac).unwrap()).unwrap();

    assert_eq!( buf, b"Hello, world!");
    
   
   // let iv = [4, 12, 92, 165, 116, 104, 184, 27, 240, 59, 141, 167, 24, 108, 2, 1, 16];
   // let iv_as_any = Any::encode_from(&OctetString::new(iv).unwrap()).unwrap();
   // assert_eq!(encrypted_data.content_enc_alg, AlgorithmIdentifier{oid: ID_AES_128_GCM, parameters: Some(iv_as_any)});
   


}



#[test]
fn decode_encrypted_cms2 () 
{
    let cms = r#"-----BEGIN CMS-----
MIIqhAYJKoZIhvcNAQcCoIIqdTCCKnECAQMxDTALBglghkgBZQMEAgEwggXCBgkq
hkiG9w0BBwOgggWzBIIFrzCCBasCAQMxggTkpIIE4AYLKoZIhvcNAQkQDQMwggTP
AgEAMDAwGDEWMBQGA1UEAwwNUFFfS0VNX0VudGl0eQIUQXSOZ4p6lsK9vZwt87J1
98DHAEQwCwYJYIZIAWUDBAQCBIIEQKNLCxqGGlyGu/PowqlSwrxaYXOVX3iNdNFV
KU0U79lk3rw2rvooOcXHhT1VNkxgcxZNW4m6azi4ldeSlLlXycopgGw6oDF4au27
KitaDUb7r4JxIrNPvzGAz08bIQfSpvw+u9++kDSmnXu2/Hiz1cZ9UqDw8bGTCalr
jbtbBTRXADMgH/R3H5rcuGpW0Hg5UAZBovxPcggLX/2GStrv4Rv/Gjno8GiEDd7v
J3QqaCrnjffOQ+yLqmVzKthRhkbWCgWHCYNAEdAPvZCixUTNXzKYjoxxwrkZAUj0
LtXFdjxKBKnzByHwjjzcXy4405bqG8uGbLxc50OGKQLGcPAbodD0KpOma9QfGAxc
1enYLuBuq2JbSehlqJ4A2Bl7sCUXYq6E9k+afylUlaWYHX/9+bmAmkrz1UJdlSKP
qg55+LrMYbJLimeF/ACpf+Kf20coy9Jrp6bMvnFesjqTdhF0g7AXyuGKJdLMRI+S
zsl5nmTu0c2X7efghxNHgu4bTcVdjKoPprVunlPh7C6xWX7T8p0CBb2zHGqIXUxr
E1vB1NyHU5iBnD6iDGirdO/xCDRLLTLyiSt2Hy64lWhr1r1mmXIWJJy/9VBcMhC3
ybR/WhV7fAkgqZy1e+OF8Ux8QYPNGprWzCppduD7pHHIAObIPEtkdTG5oikuaVrL
rqpDFah+jDbK7obwewt3OB2/WpppoebiiDP5T0pEu3VHHdQT1magSv9+tnSpBdS8
dzeTIFgggAWjxtqqkn4FtkRcaPVIhfJrZJeihnesLvYB1sCPTVkEN4K9ihxcEwAa
K1/A6URHZL92LJp+0W76iAqK3QOga74HXXwBNGi/5czppXqSREWCxsWn+Dd4mn6I
VBKbpNm006XxZE9XIFGYrN7/WFk3FGUpZEvaz7T/YEw7x6bIyYJWMyQwJtIvd9kP
g+f9iWM6XoIPo1dtR8cRVRMDlPvRNxcslq22Vy9+j5yojX1eeehC+cxv6iJe97Mh
omI+PKygXY7WuEB0smtLjNuEBfFT/fKuxnCLdSgqJt+Ngxd2Z5mIvrWRDBddtHha
3FDkRbLxsXKGKZet7/gqFY0Uw7yiHOnTaj0XWpTRV1b6kIf4mQxKCFkxoLdyGH4U
+nmYk1f296SCWd1RIDToRpjvTHZWXTMsm4W7EDWY55MlkYSSUVwDIhc7eBijQQ5T
GifwNGHpnLv3iAigHltklrJJpEYg5oM9qd7ohShngzBZE6A+x3DyaDqLonjn2gIQ
9kIfU7r2rUHZswpXycTtvbwZaU943GgTgKPvIwjld9StdDZkXMq4N+HMOj/J25YH
fymQU6yuDxJ0uWXxakCnK8EgAtWxajqZH4T+D6Da/5K+1Iftcqgx7EyBtWTkPq8p
1mNufV1w8aPCTT3F4IlaWy+ppLQdDbpJfLOBvyjyrZMOpGmfOZQjRQlaFyOUCy8s
a3c6hMSbMA0GCyqGSIb3DQEJEAMcAgEgMAsGCWCGSAFlAwQBLQQoeX0JCyG2RbcC
GW/quf2kw+jEk4JDlVVNeSqQYVUmeBUljD3BGhDOajCBvQYJKoZIhvcNAQcBMB0G
CWCGSAFlAwQBKgQQd6x7l3xyCIRGeWZ12vmMdoCBkOlEtSQYVUa6GOu1U+49gIoG
x9IUpVE9uP7ddb6YzVfPSMykQpJo/wr4PATCfZKVkhlpQtPvpeApJR3Nzr7LdgSl
NahWJcWuMYy8thqQuo1tQAzu7zKSTG10l7M+tYrRhEs7E9fRfj7FNXo22GZ4abZk
wrpSDuGuHBwjBOAhnbqZGTloTYsqr+fLL06eFQv7aqCCFh0wghYZMIIJFqADAgEC
AhQuvD/UG4q83aYxAi+RKvAf0ykjAjALBglghkgBZQMEAxIwYTELMAkGA1UEBhMC
QVUxETAPBgNVBAgMCFZpY3RvcmlhMRMwEQYDVQQHDApOdW5hd2FkaW5nMRQwEgYD
VQQKDAtFeGFtcGxlIE9yZzEUMBIGA1UEAwwLZXhhbXBsZS5jb20wHhcNMjYwMTA3
MDQxNDQ1WhcNMjcwMTA3MDQxNDQ1WjBhMQswCQYDVQQGEwJBVTERMA8GA1UECAwI
VmljdG9yaWExEzARBgNVBAcMCk51bmF3YWRpbmcxFDASBgNVBAoMC0V4YW1wbGUg
T3JnMRQwEgYDVQQDDAtleGFtcGxlLmNvbTCCB7IwCwYJYIZIAWUDBAMSA4IHoQAj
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
-----END CMS-----"#;

    let priv_key4 = hex!("2D83A55A26AC282064D78C6D0FC044FB8EE1FED51923EC479594D3B0C5969E227560AB1AB9538908D1A669528EDF9F92CD9891A55761190941700457046C73C1");

    let priv_signing_key = hex!("E4E58C45AFC02596676D9EBDCCCD9029A6CA5E7824608829C5B5A3CB893F8C01");

    let pem = pem::parse(cms).unwrap();
    let _cms = cms::content_info::ContentInfo::from_der(pem.contents()).unwrap();

    let kb = keyblock::tr34::TR34KeyToken::from_der(pem.contents()).unwrap();

    //let kp = MlDsa65::key_gen_internal(&priv_signing_key.into());
    let kp = SigningKey::<MlDsa65>::from_seed(&priv_signing_key.into());
    //let verification_key = kp.signing_key();

    let vk = TR34VerifyRustCrypto{verify_key: kp.verifying_key().clone()};

    let s = kb.verify_signature(vk);
    assert_eq! ( s, true);

    
    //println! ( "kb={:02X?}", kb.get_inner_enveloped_data());

    let _inner = kb.get_inner_enveloped_data().unwrap();

    //println! ( "header={:02X?}", kb.get_key_block_header());

    // let private_ml_kem = pem::parse(private_ml_kem).unwrap();
    // let private_1 = pkcs8::PrivateKeyInfo::from_der(private_ml_kem.contents()).unwrap();
    // println!( "pri={:02X?}", private_1.private_key);
    //let priv_key = <MlKem768 as KemCore>::DecapsulationKey::from_der(private_ml_kem.contents());
    //let priv_key5 = <MlKem768 as KemCore>::DecapsulationKey::from_bytes(&Array::from(priv_key4));
    let (priv_key6, _pub_key6) = MlKem768::generate_deterministic(&Array::try_from(&priv_key4[..32]).unwrap(), &Array::try_from(&priv_key4[32..]).unwrap());

    //println! ( "pub_key6={:02X?}", pub_key6.as_bytes());

    let dec = TR34DecryptRustCrypto{ priv_key: priv_key6 };

    let r = kb.get_plaintext_key2(dec);

    println! ( "{:02X?}", r);

    
}
