use std::time::Duration;
use std::str::FromStr;

use aes_kw::{AesKw, KeyInit};
use cipher::{BlockModeDecrypt, KeyIvInit};
use base64::Engine;
use cms::cert::IssuerAndSerialNumber;
use cms::cert::x509::{Certificate, Version};
use cms::cert::x509::ext::ToExtension;
use cms::cert::x509::ext::pkix::name::GeneralName;
use cms::cert::x509::ext::pkix::{AuthorityKeyIdentifier, BasicConstraints, CrlNumber, KeyUsage, KeyUsages, SubjectAltName, SubjectKeyIdentifier};
use cms::cert::x509::name::Name;
use cms::cert::x509::serial_number::SerialNumber;
use cms::cert::x509::time::{Time, Validity};
use cms::cert::{x509::{attr::Attribute, certificate::Rfc5280}};
use cms::content_info::CmsVersion;
use cms::enveloped_data::{OriginatorIdentifierOrKey::OriginatorKey, RecipientInfo::Kari, KeyAgreeRecipientIdentifier};
use der::{Any, DateTime, Decode, Encode, asn1::{OctetString, SetOfVec, UtcTime}};
use der::oid::AssociatedOid;
use der::oid::db::rfc5753::{DH_SINGLE_PASS_STD_DH_SHA_512_KDF_SCHEME};
use der::oid::db::rfc5911::{ID_AES_256_CBC, ID_AES_256_WRAP, ID_CONTENT_TYPE, ID_DATA, ID_MESSAGE_DIGEST, ID_SIGNED_DATA, ID_SIGNING_TIME}; 
use der::oid::db::rfc5912::{ECDSA_WITH_SHA_256, ECDSA_WITH_SHA_512, ID_EC_PUBLIC_KEY, ID_SHA_512, SECP_521_R_1};
use der::oid::db::rfc6268::{ID_ENVELOPED_DATA};
use ecdsa::signature::{Verifier, hazmat::PrehashVerifier};
use kdfs::{InitSalt, ansi_x9_63::X963Kdf};
use kems::{rfc5753::{DhSinglePassStdDhSha512KdfScheme}};
use kems::{Array, Capsulator, Decapsulate};
use keyblock::{tr34::{TR34Enveloped, TR34KeyToken, TR34Signed}, tr34openssl::{EccCmsSharedInfo, TR34DecryptOpenssl, TR34VerifyOpenssl}};
use kems::SetKdf;
use hex_literal::hex;
use p521::{elliptic_curve, NistP521};
use rsa::pkcs8::spki::{AlgorithmIdentifier, AlgorithmIdentifierOwned};
use sec1::{consts::U32, EcParameters, EcPrivateKey};
use sha1::{Digest, Sha1};
use sha2::{Sha256, Sha512};


/* Root key sample from X9.139 2025, ??  */
pub const SAMPLE_ROOT_KEY_SEC1:&str = "-----BEGIN EC PRIVATE KEY-----\
            MIHcAgEBBEIAwrTLgpy2/uZYdB4YdVsbpGPKjzs+Bp1kb/UlRXbX6LUWHOfZr5WD\
            NknLzsuYcGQOvyl+DoAQid+hNKboigDcozqgBwYFK4EEACOhgYkDgYYABABLyT3d\
            m0DDari8pmjkAelOuNFZimctgBVXJuvHKX4GMltvjbPv+/wfDS8XaqKeb4d+QA5j\
            3whabL/ZB2bHo/AmtQDS8yN+HOpaejjM3jyquyip+39tdv5E3NPuIF01R6McJx8N\
            4ddFwVlY/xVAeVcJcPf+rPkytC9GkVlRcGzDBUb8uA==\
            -----END EC PRIVATE KEY-----";


//A.1.1 139B CA Certificate
pub const SAMPLE_ROOT_CERT: &str = "-----BEGIN CERTIFICATE-----\
            MIICojCCAgOgAwIBAgIJAK5ize7B8y6rMAoGCCqGSM49BAMCMEMxCzAJBgNVBAYT\
            AlVTMQ0wCwYDVQQIDARVdGFoMQ0wCwYDVQQKDARBTlNJMRYwFAYDVQQDDA1QLTUy\
            MSBUZXN0IENBMB4XDTI1MDExMDE3NDU0MloXDTM1MDEwODE3NDU0MlowQzELMAkG\
            A1UEBhMCVVMxDTALBgNVBAgMBFV0YWgxDTALBgNVBAoMBEFOU0kxFjAUBgNVBAMM\
            DVAtNTIxIFRlc3QgQ0EwgZswEAYHKoZIzj0CAQYFK4EEACMDgYYABABLyT3dm0DD\
            ari8pmjkAelOuNFZimctgBVXJuvHKX4GMltvjbPv+/wfDS8XaqKeb4d+QA5j3wha\
            bL/ZB2bHo/AmtQDS8yN+HOpaejjM3jyquyip+39tdv5E3NPuIF01R6McJx8N4ddF\
            wVlY/xVAeVcJcPf+rPkytC9GkVlRcGzDBUb8uKOBnDCBmTAMBgNVHRMEBTADAQH/\
            MF0GA1UdIwRWMFShR6RFMEMxCzAJBgNVBAYTAlVTMQ0wCwYDVQQIDARVdGFoMQ0w\
            CwYDVQQKDARBTlNJMRYwFAYDVQQDDA1QLTUyMSBUZXN0IENBggkArmLN7sHzLqsw\
            HQYDVR0OBBYEFAcJE3efk8L3KZbPvSPj05f5iescMAsGA1UdDwQEAwIBBjAKBggq\
            hkjOPQQDAgOBjAAwgYgCQgDtce8d765QqlqSauy6muXPgdwdZIjCe3rL6gy/lU6G\
            KfvM+/yD1DvZTqWPDELD1QGti3inkUBvE/X0xrTyH8IdsQJCAOw2DuPACz5xxJGQ\
            zdmhROBEP+ZHC0QSYvhjhpR2og1pFz835XYAyUr0SY78rWDsaYYjVn//VRHl1CB2\
            Wc/7CWdW\
            -----END CERTIFICATE-----";
  
//A.1.1 139B KDH Signer Key
pub const SAMPLE_KDH_SIGNER_KEY: &str = "-----BEGIN EC PRIVATE KEY-----\n\
            MIHcAgEBBEIB6MILLBHLMquU7EMH7oLDtkYipeErU5Kahi8rdyPqQe+R11d//3uF\n\
            PEG/EgasjzWOSTmYeiCED1Tak7YXZEFNZ6mgBwYFK4EEACOhgYkDgYYABAGEFh88\n\
            GGzTnp7/2XvPycL6NAb9ox5BeQS39fAIyNyjjpLan0Tjj/QdWO8VlJfoHodiUbW6\n\
            DULsCmUzucL4mu90BQCTD7HNpftl8v4kWGCeEceng/YAmMgvk3BT4fMhNztXHqUh\n\
            PJ/UlN6s48wh3LYvADbPkgITUFPYMtyUwpYbVhz28Q==\n\
            -----END EC PRIVATE KEY-----";
 
//A.1.1 139B KDH Signer Certificate
pub const SAMPLE_KDH_SIGNER_CERT: &str = "-----BEGIN CERTIFICATE-----\
            MIIC7zCCAdqgAwIBAgIJAIRz7syolQSKMA0GCSqGSIb3DQEBCwUAMFoxCzAJBgNV\
            BAYTAlVTMRUwEwYDVQQIDAxQZW5uc3lsdmFuaWExEjAQBgNVBAcMCUZyYW5jb25p\
            YTEPMA0GA1UECgwGQ0ExVExTMQ8wDQYDVQQLDAZDQTFUTFMwHhcNMjQwODIwMTUw\
            NDQzWhcNMzQwODE4MTUwNDQzWjA/MQswCQYDVQQGEwJVUzENMAsGA1UECAwEVXRh\
            aDEQMA4GA1UECgwHVXRpbWFjbzEPMA0GA1UEAwwGU2lnbmVyMIGbMBAGByqGSM49\
            AgEGBSuBBAAjA4GGAAQABxUXGfzsppbq2FrfEMLoS0ANf5KbmgN2F1Bta9YThdym\
            LtJo8FhnLmN/3veHYbL4EXpjwcqqdFuZNENBut63PQ0A9QxdHob/bgS53b0JjaVg\
            ygJaSAXnirRpIDe9ovp6uPThBv2Z1UhdVYEtdat3UnDXk4KFS9itzHyF5rXzWda4\
            0/ajXjBcMAkGA1UdEwQCMAAwHwYDVR0jBBgwFoAULquPADAFitncBsJYuqGMiGur\
            AvMwHQYDVR0OBBYEFO6Jk8E+NdnsP1RslXIeQRzAy6UiMA8GA1UdEQQIMAaHBMCo\
            D1kwDQYJKoZIhvcNAQELBQADgf8AAPwkXS6nJ/cl3awsI6pMPpFrNkOEOikYOr/G\
            o4CfxCFLGrkI+eUaJIP/m1Oe//Gjh/Tuf6BbESHTCOv+LO6RP6kF6Wr1R0CLU2+a\
            Uk1iVU7u3jpiHsfwQmhYbNlJhFuHJAxCgV4INBfmevp8Vconw+zr0aeuJrpQrGhG\
            Fmjp/RWtk1W5CFbKQ38YJD4Y1E1ZDe9WRN2LqXF2QMUNVcXA00V8b0czEe1ffzBL\
            PoCICbnZ+Dzd9VFk1q/VyQwyE43g5waS2CslkCTbm+ezp//zA3q2RACIIs11Xe00\
            gp2D0tShvb/eSLCe4xQLEhFJpBXb5HUV8hCSZoX/Bbj1NF0=\
            -----END CERTIFICATE-----";

            //A.1.1 139B KDH Signer Certificate - What I believe is the correct certificate
pub const SAMPLE_KDH_SIGNER_CERT2: &str = "-----BEGIN CERTIFICATE-----\n\
            MIICXzCCAcCgAwIBAgIJALIEwr4+D3kDMAoGCCqGSM49BAMCMEMxCzAJBgNVBAYT\n\
            AlVTMQ0wCwYDVQQIDARVdGFoMQ0wCwYDVQQKDARBTlNJMRYwFAYDVQQDDA1QLTUy\n\
            MSBUZXN0IENBMB4XDTI1MDEyODE2MDk1NloXDTM1MDEyNjE2MDk1NlowPzELMAkG\n\
            A1UEBhMCVVMxDTALBgNVBAgMBFV0YWgxEDAOBgNVBAoMB1V0aW1hY28xDzANBgNV\n\
            BAMMBlNpZ25lcjCBmzAQBgcqhkjOPQIBBgUrgQQAIwOBhgAEAYQWHzwYbNOenv/Z\n\
            e8/Jwvo0Bv2jHkF5BLf18AjI3KOOktqfROOP9B1Y7xWUl+geh2JRtboNQuwKZTO5\n\
            wvia73QFAJMPsc2l+2Xy/iRYYJ4Rx6eD9gCYyC+TcFPh8yE3O1cepSE8n9SU3qzj\n\
            zCHcti8ANs+SAhNQU9gy3JTClhtWHPbxo14wXDAJBgNVHRMEAjAAMB8GA1UdIwQY\n\
            MBaAFAcJE3efk8L3KZbPvSPj05f5iescMB0GA1UdDgQWBBQlpRlZUSIfY9+PgTPy\n\
            pZn12CHErDAPBgNVHREECDAGhwTAqA9ZMAoGCCqGSM49BAMCA4GMADCBiAJCAWnV\n\
            RKiCkQ0Sw1I44r97vNhhgWK3vm5sqVLfISVJ8KfsdGA5S9+Y5LsnUTNpFCLOUwTQ\n\
            +zHSpfYMCmgDefLv9dKmAkIAoyq4tN0d6WwF0wmP0D1rrg1b6O0pTiTwQAMSeXjX\n\
            uNVnpQmaebM2hxtr4QwXARM13tfGCBs72RthjSoTR6thHCY=\n\
            -----END CERTIFICATE-----";

//A.1.1 139B Sample KRD 1 Key
pub const SAMPLE_KRD_1_KEY: &str = "-----BEGIN EC PRIVATE KEY-----\n\
            MIHcAgEBBEIBY/zJA8UGrK+AUFSBmAUVnCh4HZxz3CaL9HfpkapmGMhnTiJgfSYT\n\
            kcT6er24+2FSb5DEKbNBeKO5zc1/qoKzdmCgBwYFK4EEACOhgYkDgYYABAHu0ZC4\n\
            mG/DB8qUlKfMyAmQDqPE0YkI6wRM0PUUMODnmenuY14kPYHot3NJGn5eEHSrmtaV\n\
            e+VgFvlyWZHs4By7SQBoVLijIpIo2btXzqG4Jgm2mhYb0sT1UQn8Is6FbeAh7Rbh\n\
            Xt/Ua8Xfs8JPbNnH7/gjs5FuPiqtl7JFDlYlVbVeeA==\n\
            -----END EC PRIVATE KEY-----";

//A.1.1 139B Sample KRD 1 Certificate
pub const SAMPLE_KRD_1_CERT: &str = "-----BEGIN CERTIFICATE-----\n\
            MIICZDCCAcWgAwIBAgIJALIEwr4+D3kFMAoGCCqGSM49BAMCMEMxCzAJBgNVBAYT\n\
            AlVTMQ0wCwYDVQQIDARVdGFoMQ0wCwYDVQQKDARBTlNJMRYwFAYDVQQDDA1QLTUy\n\
            MSBUZXN0IENBMB4XDTI1MDEyODE5MzQxOVoXDTM1MDEyNjE5MzQxOVowRDELMAkG\n\
            A1UEBhMCVVMxDTALBgNVBAgMBFV0YWgxEDAOBgNVBAoMB1V0aW1hY28xFDASBgNV\n\
            BAMMCzU1NS0wMDAtNTIxMIGbMBAGByqGSM49AgEGBSuBBAAjA4GGAAQB7tGQuJhv\n\
            wwfKlJSnzMgJkA6jxNGJCOsETND1FDDg55np7mNeJD2B6LdzSRp+XhB0q5rWlXvl\n\
            YBb5clmR7OAcu0kAaFS4oyKSKNm7V86huCYJtpoWG9LE9VEJ/CLOhW3gIe0W4V7f\n\
            1GvF37PCT2zZx+/4I7ORbj4qrZeyRQ5WJVW1XnijXjBcMAkGA1UdEwQCMAAwHwYD\n\
            VR0jBBgwFoAUBwkTd5+Twvcpls+9I+PTl/mJ6xwwHQYDVR0OBBYEFE8Vy2l4pG2G\n\
            oYyPYc6jw7mrT9HsMA8GA1UdEQQIMAaHBMCoD1kwCgYIKoZIzj0EAwIDgYwAMIGI\n\
            AkIBd9teq6QbExzESGsaLJqaDzRi4iDldqqimpNdj3+HzuhFDXZm6SSMcV/3Qge9\n\
            zup/l71CufSr+YLW00MzW0V4zSoCQgHg2KAF0wD87VV7W5gQSS73R0LA813iaV6e\n\
            Sx1GB9RswkO+YD/D1ekzumVhwlRLzpJ7UBqqmtVfo10Xim0btsX3eg==\n\
            -----END CERTIFICATE-----";

//A.1 X9-AWKB
pub const SAMPLE_AWKB: &str = "\
            MIIHyAYJKoZIhvcNAQcCoIIHuTCCB7UCAQExDTALBglghkgBZQMEAgMwggJJBgkq\
            hkiG9w0BBwGgggI6BIICNjCCAjIGCSqGSIb3DQEHA6CCAiMwggIfAgECMYIBOKGC\
            ATQCAQOggZehgZQwCQYHKoZIzj0CAQOBhgAEAKpxx7ZWz7qVLes9Cf8rtdccYGRY\
            1EQXXct21chMj2d3dy9SrxNmbjSKqZwJ1oWbV/xwK+SHp/5of9mfrnt5idhaAYKH\
            CNTX483gGrrgF/Jl2ijXAuUFOOVbOatC2BFdggdBtUi8dERSjMqcT4X8yTHQpi8S\
            NzlGvoNGaAWr8Z8TRulUMBUGBiuBBAELAzALBglghkgBZQMEAS0wfjB8MFAwQzEL\
            MAkGA1UEBhMCVVMxDTALBgNVBAgMBFV0YWgxDTALBgNVBAoMBEFOU0kxFjAUBgNV\
            BAMMDVAtNTIxIFRlc3QgQ0ECCQCyBMK+Pg95BQQo3SDW0678K7IyddDdXAN73jlo\
            DP7JB7mZ8VTagOebhEG1EJYcOIKZPTCB3QYJKoZIhvcNAQcBMB0GCWCGSAFlAwQB\
            KgQQ+Pdc9DM8dEAnt0SQpkym54CBsA21Tfmo4UkIE8grDbxwgjN5IHLge0Rlb3AA\
            Xqk/YyEynUHmYi54ihPkHvs0G3f1Rc9wbOHrvAcXmj51VPn1u+alwPxshIDd9Qxk\
            YG52En15gzJCKY7TBehwb2tcgE/R1H3OAAON7FGD8Cm4l0w/qw4SLpGU1q364wwo\
            qLjygvE6LPjNLWUV1lx3hK2o8IYYTcSgAEirL8uQGmzabdu0irdvRuzfXzHL8Hzu\
            mgw7bgHOoIICYzCCAl8wggHAoAMCAQICCQCyBMK+Pg95AzAKBggqhkjOPQQDAjBD\
            MQswCQYDVQQGEwJVUzENMAsGA1UECAwEVXRhaDENMAsGA1UECgwEQU5TSTEWMBQG\
            A1UEAwwNUC01MjEgVGVzdCBDQTAeFw0yNTAxMjgxNjA5NTZaFw0zNTAxMjYxNjA5\
            NTZaMD8xCzAJBgNVBAYTAlVTMQ0wCwYDVQQIDARVdGFoMRAwDgYDVQQKDAdVdGlt\
            YWNvMQ8wDQYDVQQDDAZTaWduZXIwgZswEAYHKoZIzj0CAQYFK4EEACMDgYYABAGE\
            Fh88GGzTnp7/2XvPycL6NAb9ox5BeQS39fAIyNyjjpLan0Tjj/QdWO8VlJfoHodi\
            UbW6DULsCmUzucL4mu90BQCTD7HNpftl8v4kWGCeEceng/YAmMgvk3BT4fMhNztX\
            HqUhPJ/UlN6s48wh3LYvADbPkgITUFPYMtyUwpYbVhz28aNeMFwwCQYDVR0TBAIw\
            ADAfBgNVHSMEGDAWgBQHCRN3n5PC9ymWz70j49OX+YnrHDAdBgNVHQ4EFgQUJaUZ\
            WVEiH2Pfj4Ez8qWZ9dghxKwwDwYDVR0RBAgwBocEwKgPWTAKBggqhkjOPQQDAgOB\
            jAAwgYgCQgFp1USogpENEsNSOOK/e7zYYYFit75ubKlS3yElSfCn7HRgOUvfmOS7\
            J1EzaRQizlME0Psx0qX2DApoA3ny7/XSpgJCAKMquLTdHelsBdMJj9A9a64NW+jt\
            KU4k8EADEnl417jVZ6UJmnmzNocba+EMFwETNd7XxggbO9kbYY0qE0erYRwmoYIB\
            JDCCASAwgYICAQEwCgYIKoZIzj0EAwIwQzELMAkGA1UEBhMCVVMxDTALBgNVBAgM\
            BFV0YWgxDTALBgNVBAoMBEFOU0kxFjAUBgNVBAMMDVAtNTIxIFRlc3QgQ0EXDTI1\
            MDEyOTE3MzQxMloXDTI2MDEyOTE3MzQxMlqgDjAMMAoGA1UdFAQDAgEBMAoGCCqG\
            SM49BAMCA4GMADCBiAJCAcnqme8Z3UgZBBG7Zhh6xl84TsRE2HMnMZQR+z4WjAm7\
            mE74zNCiX7khYVQ7I9K+umBgdMm5DuyfU1mjHye7bIOXAkIBqFuUn6sGgFsfGKBI\
            sfPfblpjZcmYEwofBC+FyMZKbopz2cZuGVX4euVmZNoWZB2uX0e7TjTn3L2JRZ9A\
            wrGHrdcxggHDMIIBvwIBATBQMEMxCzAJBgNVBAYTAlVTMQ0wCwYDVQQIDARVdGFo\
            MQ0wCwYDVQQKDARBTlNJMRYwFAYDVQQDDA1QLTUyMSBUZXN0IENBAgkAsgTCvj4P\
            eQMwCwYJYIZIAWUDBAIDoIHAMBgGCSqGSIb3DQEJAzELBgkqhkiG9w0BBwEwHAYJ\
            KoZIhvcNAQkFMQ8XDTI1MDEyOTE4MjQ0NVowNQYJKoZIhvcNAQcBMSgEJkQwMDM4\
            SzFBRDAwTjAyMDBLQzEwMDFBRjMzNTMyNDA0MDIwNlIxME8GCSqGSIb3DQEJBDFC\
            BECp3lTZIkdX1wWkBRt+ucWEecHDp6MraqfmQ/XXTDGOKJRaRJ4k4f+OJnLWsrfy\
            yL2BvJyHfiTfvyPN49wmI8dZMAoGCCqGSM49BAMEBIGLMIGIAkIBOzZ05vGmTGV7\
            2U6q/yMjuG+CWJCZp4H+65kt+dB4ddXjk05AkQncKa8fCnY+ME26peR/EgS7p8rU\
            cwfVgE/02DQCQgG95ZGUIE29J9/7xUwDjSYSjgFAvp0n0gAaOceI1VZ3CQN/0Rft\
            JZpc0Uo573kHoa9B1ZjT/YbNQXrefBgMXtqlHA==";

pub const SAMPLE_AWKB2: &str = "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";

// ECParameters ::= CHOICE {
//    namedCurve         OBJECT IDENTIFIER
//    -- implicitCurve   NULL
//    -- specifiedCurve  SpecifiedECDomain
//  }
// #[derive(Clone, Debug, Eq, PartialEq, Sequence)] // NOTE: added `Sequence`
// struct ECParameters {
//     namedCurve: ObjectIdentifier,

// }


/// Implementation of ECPrivateKey from  container from RFC 5915
/// ECPrivateKey ::= SEQUENCE {
//      version        INTEGER { ecPrivkeyVer1(1) } (ecPrivkeyVer1),
//      privateKey     OCTET STRING,
//      parameters [0] ECParameters {{ NamedCurve }} OPTIONAL,
//      publicKey  [1] BIT STRING OPTIONAL
//    }

// #[derive(Clone, Debug, Eq, PartialEq, Sequence)] // NOTE: added `Sequence`
// struct ECPrivateKey {
//     version: u8, // Version 1
//     //authsafe: PKCSData,
//     //authsafe: cms::content_info::ContentInfo,
//     //mac_data: MacData,
//     //rr: Box<dyn AnyObject>,
//     //modulus: Vec<u8>,
//     private_key: OctetString,
//     #[asn1(context_specific = "0", tag_mode = "IMPLICIT", optional = "true")]
//     parameters: Option<ECParameters>,
//     #[asn1(context_specific = "1", tag_mode = "EXPLICIT", optional = "true")]
//     public_key: Option<BitString>,
// }


fn get_ca_priv() -> p521::SecretKey 
{
    let kdh_key_pem = pem::parse(SAMPLE_ROOT_KEY_SEC1).unwrap();
    p521::SecretKey::from_sec1_der(kdh_key_pem.contents()).unwrap()
}
// fn get_ca_priv_openssl() -> openssl::pkey::PKey<openssl::pkey::Private >
// {
//     //let kdh_key_pem = pem::parse(SAMPLE_ROOT_KEY_SEC1).unwrap();
//     openssl::pkey::PKey::private_key_from_pem(SAMPLE_ROOT_KEY_SEC1.as_bytes()).unwrap()
// }
fn get_kdh_signer_priv() -> p521::SecretKey 
{
    let kdh_key_pem = pem::parse(SAMPLE_KDH_SIGNER_KEY).unwrap();
    p521::SecretKey::from_sec1_der(kdh_key_pem.contents()).unwrap()
}
fn get_kdh_signer_priv_openssl() -> openssl::pkey::PKey<openssl::pkey::Private >
{
    //let kdh_key_pem = pem::parse(SAMPLE_ROOT_KEY_SEC1).unwrap();
    openssl::pkey::PKey::private_key_from_pem(SAMPLE_KDH_SIGNER_KEY.as_bytes()).unwrap()
}
fn get_kdh_signer_pub_openssl () -> openssl::pkey::PKey<openssl::pkey::Public>
{
    let x = openssl::x509::X509::from_pem(SAMPLE_KDH_SIGNER_CERT2.as_bytes());
    return x.unwrap().public_key().unwrap();
}

fn get_krd_1_priv() -> p521::SecretKey 
{
    let kdh_key_pem = pem::parse(SAMPLE_KRD_1_KEY).unwrap();
    p521::SecretKey::from_sec1_der(kdh_key_pem.contents()).unwrap()
}
fn get_krd_1_priv_openssl() -> openssl::pkey::PKey<openssl::pkey::Private >
{
    //let kdh_key_pem = pem::parse(SAMPLE_ROOT_KEY_SEC1).unwrap();
    openssl::pkey::PKey::private_key_from_pem(SAMPLE_KRD_1_KEY.as_bytes()).unwrap()
}
fn get_krd_1_pub_openssl () -> openssl::pkey::PKey<openssl::pkey::Public>
{
    let x = openssl::x509::X509::from_pem(SAMPLE_KRD_1_CERT.as_bytes());
    return x.unwrap().public_key().unwrap();
}

fn get_ca_cert() -> Certificate 
{
    let kdh_key_pem = pem::parse(SAMPLE_ROOT_CERT).unwrap();
    Certificate::from_der(kdh_key_pem.contents()).unwrap()
}
fn get_kdh_signer_cert() -> Certificate
{
    let kdh_key_pem = pem::parse(SAMPLE_KDH_SIGNER_CERT2).unwrap();
    Certificate::from_der(kdh_key_pem.contents()).unwrap()
    // I believe there is a mistake in the PEM formatted cert, the serial number is incorrect
    //cert.tbs_certificate.serial_number = cms::cert::x509::serial_number::SerialNumber::new (&hex!("00B204C2BE3E0F7903")).unwrap();
    //cert

}
fn get_kdh_issuer_and_serial() -> cms::cert::IssuerAndSerialNumber {
    let cert = get_kdh_signer_cert();
    return cms::cert::IssuerAndSerialNumber {
        issuer: cert.tbs_certificate().issuer().clone(), 
        serial_number: cert.tbs_certificate().serial_number().clone()};
}

fn get_krd_1_cert() -> cms::cert::x509::Certificate
{
    let kdh_key_pem = pem::parse(SAMPLE_KRD_1_CERT).unwrap();
    Certificate::from_der(kdh_key_pem.contents()).unwrap()
}
fn get_krd_1_issuer_and_serial() -> cms::cert::IssuerAndSerialNumber {
    let cert = get_krd_1_cert();
    return cms::cert::IssuerAndSerialNumber {
        issuer: cert.tbs_certificate().issuer().clone(), 
        serial_number: cert.tbs_certificate().serial_number().clone()};
}


#[test]
fn decode_ca_priv() {
    let root_pem = pem::parse(SAMPLE_ROOT_KEY_SEC1).unwrap();

    let root_priv_key = EcPrivateKey::from_der ( root_pem.contents()).unwrap();
    let private_key = elliptic_curve::SecretKey::<NistP521>::from_sec1_der(root_pem.contents()).unwrap();

    assert_eq! ( root_priv_key.private_key, private_key.to_bytes().as_slice());
    assert_eq! ( root_priv_key.parameters, Some(EcParameters::NamedCurve(SECP_521_R_1)) );
   
    assert_eq! ( *root_priv_key.public_key.unwrap(), *private_key.public_key().to_sec1_bytes());
}
#[test]
fn decode_ca_cert() -> Result<(), der::Error>{
    let kdh_key_pem = pem::parse(SAMPLE_ROOT_CERT).unwrap();

    let root_cert = Certificate::from_der( kdh_key_pem.contents()).unwrap();
    // Validate fields in the certificate body
    {
        let tbs_cert = root_cert.tbs_certificate();

        assert_eq! ( tbs_cert.version(), cms::cert::x509::Version::V3);
        assert_eq! ( tbs_cert.serial_number(), &SerialNumber::<Rfc5280>::new(&hex!("00AE62CDEEC1F32EAB"))?);
        assert_eq! ( tbs_cert.issuer(), &Name::from_str("CN=P-521 Test CA,O=ANSI,ST=Utah,C=US").unwrap());
        
        let not_before = cms::cert::x509::time::Time::UtcTime(UtcTime::from_unix_duration(Duration::new(1736531142, 0))?); // 2025-1-10 17:45:42
        let not_after = cms::cert::x509::time::Time::UtcTime(UtcTime::from_unix_duration(Duration::new(2051891142, 0))?); // 2035-1-8 17:45:42
        assert_eq! ( tbs_cert.validity(), &Validity::new(not_before, not_after));
        assert_eq! ( tbs_cert.subject(), &Name::from_str("CN=P-521 Test CA,O=ANSI,ST=Utah,C=US").unwrap());
        
        assert_eq! ( tbs_cert.subject_public_key_info().algorithm, AlgorithmIdentifier{oid: ID_EC_PUBLIC_KEY, parameters: Some(Any::from(SECP_521_R_1))});
        assert_eq! ( tbs_cert.subject_public_key_info().subject_public_key.as_bytes().unwrap(), get_ca_priv().public_key().to_sec1_bytes().as_ref(), );

        assert_eq! ( tbs_cert.issuer_unique_id(), &None);
        assert_eq! ( tbs_cert.subject_unique_id(), &None);

        let subject = &tbs_cert.subject();
        
        // Extension 1 - CE_BASIC_CONSTRAINTS, ca = true
        let basic_contraints = BasicConstraints{ca: true, path_len_constraint: None};
        let mut basic_constraints_extension = basic_contraints.to_extension(&subject, &[])?;
        basic_constraints_extension.critical = false;

        // Extension 2 - ID_CE_AUTHORITY_KEY_IDENTIFIER, includes certificate issuer and serial number
        let key_authority = AuthorityKeyIdentifier{key_identifier: None, authority_cert_issuer: Some(vec![GeneralName::DirectoryName(root_cert.tbs_certificate().issuer().clone())]), authority_cert_serial_number: Some(root_cert.tbs_certificate().serial_number().clone())};
        let key_authority_extension = key_authority.to_extension(&subject, &[]).unwrap();
        
        // Extension 3 - ID_CE_SUBJECT_KEY_IDENTIFIER, hash of subject key 
        let public_key_hash = Sha1::digest(tbs_cert.subject_public_key_info().subject_public_key.as_bytes().unwrap());
        let subject_key_identifier = SubjectKeyIdentifier(OctetString::new(public_key_hash.as_slice()).unwrap());
        let subject_key_identifier_extension = subject_key_identifier.to_extension(&root_cert.tbs_certificate().subject(), &[]).unwrap();

        // Extension 4 - ID_CE_KEY_USAGE, flags indicating the key usages
        let mut key_usage_extension = KeyUsage::from(KeyUsages::KeyCertSign | KeyUsages::CRLSign).to_extension(&root_cert.tbs_certificate().subject(), &[]).unwrap();
        key_usage_extension.critical = false;
        
        // Verify all extensions 
        assert_eq!( tbs_cert.extensions(), Some(&vec![basic_constraints_extension, key_authority_extension, subject_key_identifier_extension, key_usage_extension]));
        }


    // Verify signature
    {
        assert_eq! ( root_cert.signature_algorithm(), &AlgorithmIdentifier{oid: ECDSA_WITH_SHA_256, parameters: None});
        let signature = p521::ecdsa::Signature::from_der(root_cert.signature().as_bytes().unwrap()).unwrap();

        let verifying_key = p521::ecdsa::VerifyingKey::from_sec1_bytes(root_cert.tbs_certificate().subject_public_key_info().subject_public_key.as_bytes().unwrap()).unwrap();
        assert_eq!( verifying_key.as_affine(), get_ca_priv().public_key().as_affine());
        
        // By default rustcrypto ECDsa uses SHA512 for P521 keys
        // Use prehash, although it doesn't allow hashes less than half the size of EC field size.. pad it out
        let digest = Sha256::digest(root_cert.tbs_certificate().to_der().unwrap());
        assert!(verifying_key.verify_prehash(&[[0u8;32].as_slice(), digest.as_slice()].concat(), &signature ).is_ok());
        //let v = verifying_key.verify_prehash();
    }
  Ok(())
}


// Read 
#[test]
fn decode_kdh_priv() {
    let kdh_key_pem = pem::parse(SAMPLE_KDH_SIGNER_KEY).unwrap();
    let kdh_key_struct = EcPrivateKey::from_der ( kdh_key_pem.contents()).unwrap();
    let kdh_key_rustcrypto = p521::SecretKey::from_sec1_der(kdh_key_pem.contents()).unwrap();

    assert_eq!( kdh_key_struct.private_key, kdh_key_rustcrypto.to_bytes().as_slice());
    assert_eq!( kdh_key_struct.parameters, Some(EcParameters::NamedCurve(SECP_521_R_1)) );
    assert_eq!( *kdh_key_struct.public_key.unwrap(), *kdh_key_rustcrypto.public_key().to_sec1_bytes());
}
#[test]
fn decode_kdh_cert() -> Result<(), der::Error> {
    let kdh_key_pem = pem::parse(SAMPLE_KDH_SIGNER_CERT2).unwrap();

    let kdh_signing_cert = cms::cert::x509::Certificate::from_der( kdh_key_pem.contents()).unwrap();
    
    let priv_key = get_kdh_signer_priv();
    let pub_key = priv_key.public_key();

    assert_eq! ( pub_key.to_sec1_bytes().as_ref(), kdh_signing_cert.tbs_certificate().subject_public_key_info().subject_public_key.as_bytes().unwrap()); // matches the public key associated with the private key
    assert_eq! ( kdh_signing_cert.tbs_certificate().issuer(), get_ca_cert().tbs_certificate().subject()); // Signed by root ca

    // Validate fields in the certificate body
    {
        let tbs_cert = &kdh_signing_cert.tbs_certificate();

        assert_eq! ( tbs_cert.version(), cms::cert::x509::Version::V3);
        assert_eq! ( tbs_cert.serial_number(), &SerialNumber::<Rfc5280>::new(&hex!("00B204C2BE3E0F7903"))?);
        assert_eq! ( tbs_cert.issuer(), &Name::from_str("CN=P-521 Test CA,O=ANSI,ST=Utah,C=US").unwrap());
        
        let not_before = cms::cert::x509::time::Time::UtcTime(UtcTime::from_unix_duration(Duration::new(1738080596, 0))?); // 2025-1-10 17:45:42
        let not_after = cms::cert::x509::time::Time::UtcTime(UtcTime::from_unix_duration(Duration::new(2053440596, 0))?); // 2035-1-8 17:45:42
        assert_eq! ( tbs_cert.validity(), &Validity::new(not_before, not_after));
        assert_eq! ( tbs_cert.subject(), &Name::from_str("CN=Signer,O=Utimaco,ST=Utah,C=US").unwrap());

        assert_eq! ( tbs_cert.subject_public_key_info().algorithm, AlgorithmIdentifier{oid: ID_EC_PUBLIC_KEY, parameters: Some(Any::from(SECP_521_R_1))});
        assert_eq! ( tbs_cert.subject_public_key_info().subject_public_key.as_bytes().unwrap(), get_kdh_signer_priv().public_key().to_sec1_bytes().as_ref(), );

        assert_eq! ( tbs_cert.issuer_unique_id(), &None);
        assert_eq! ( tbs_cert.subject_unique_id(), &None);

        let subject = &tbs_cert.subject();
        
        // Extension 1 - CE_BASIC_CONSTRAINTS, ca = true
        let basic_contraints = BasicConstraints{ca: false, path_len_constraint: None};
        let mut basic_constraints_extension = basic_contraints.to_extension(&subject, &[])?;
        basic_constraints_extension.critical = false;

        // Extension 2 - ID_CE_AUTHORITY_KEY_IDENTIFIER, includes certificate issuer and serial number
        let issuer_public_key_hash = sha1::Sha1::digest(get_ca_cert().tbs_certificate().subject_public_key_info().subject_public_key.as_bytes().unwrap());
        let key_authority = AuthorityKeyIdentifier{key_identifier: Some(OctetString::new(issuer_public_key_hash.as_slice()).unwrap()), authority_cert_issuer: None, authority_cert_serial_number: None};
        let key_authority_extension = key_authority.to_extension(&subject, &[]).unwrap();
        
        // Extension 3 - ID_CE_SUBJECT_KEY_IDENTIFIER, hash of subject key 
        let subject_public_key_hash = sha1::Sha1::digest(tbs_cert.subject_public_key_info().subject_public_key.as_bytes().unwrap());
        let subject_key_identifier = SubjectKeyIdentifier(OctetString::new(subject_public_key_hash.as_slice()).unwrap());
        let subject_key_identifier_extension = subject_key_identifier.to_extension(&kdh_signing_cert.tbs_certificate().subject(), &[]).unwrap();

        // Extension 4 - ID_CE_SUBJECT_ALT_NAME, 
        let subject_alternative_names = SubjectAltName(vec![GeneralName::IpAddress(OctetString::new(vec![192,168,15,89]).unwrap())]);
        let subject_alternative_names_extension = subject_alternative_names.to_extension(&subject, &[]).unwrap();
        
        // Verify all extensions 
        assert_eq!( tbs_cert.extensions(), Some(&vec![basic_constraints_extension, key_authority_extension, subject_key_identifier_extension, subject_alternative_names_extension]));
    }


    // Verify signature
    {
        assert_eq! ( kdh_signing_cert.signature_algorithm(), &AlgorithmIdentifier{oid: ECDSA_WITH_SHA_256, parameters: None});
        let signature = p521::ecdsa::Signature::from_der(kdh_signing_cert.signature().as_bytes().unwrap()).unwrap();
        let verifying_key = p521::ecdsa::VerifyingKey::from_affine(*get_ca_priv().public_key().as_affine()).unwrap();
        
        // By default rustcrypto ECDsa uses SHA512 for P521 keys
        // Use prehash, although it doesn't allow hashes less than half the size of EC field size.. pad it out
        let digest = Sha256::digest(kdh_signing_cert.tbs_certificate().to_der().unwrap());
        assert!(verifying_key.verify_prehash(&[[0u8;32].as_slice(), digest.as_slice()].concat(), &signature ).is_ok());
    }
    Ok(())
}






#[test]
fn decode_krd_1_priv() {
    let kdh_key_pem = pem::parse(SAMPLE_KRD_1_KEY).unwrap();
    
    let kdh_priv_rust_crypto = p521::SecretKey::from_sec1_pem(SAMPLE_KRD_1_KEY).unwrap();

    let kdh_private_asn1 = EcPrivateKey::from_der ( kdh_key_pem.contents()).unwrap();
    assert_eq! ( kdh_private_asn1.private_key, kdh_priv_rust_crypto.to_bytes().as_slice());
    assert_eq! ( kdh_private_asn1.parameters, Some(EcParameters::NamedCurve(SECP_521_R_1)) );
    assert_eq! ( *kdh_private_asn1.public_key.unwrap(), *kdh_priv_rust_crypto.public_key().to_sec1_bytes());

}

#[test]
fn decode_krd_1_cert() -> Result<(), der::Error> {
    let kdh_key_pem = pem::parse(SAMPLE_KRD_1_CERT).unwrap();

    let krd_cert = Certificate::from_der( kdh_key_pem.contents()).unwrap();
    
    let priv_key = get_krd_1_priv();
    let pub_key = priv_key.public_key();

    assert_eq! ( pub_key.to_sec1_bytes().as_ref(), krd_cert.tbs_certificate().subject_public_key_info().subject_public_key.as_bytes().unwrap());
    assert_eq! ( krd_cert.tbs_certificate().issuer(), get_ca_cert().tbs_certificate().subject()); // Signed by root ca

    // Validate fields in the certificate body
    {
        let tbs_cert = &krd_cert.tbs_certificate();

        assert_eq! ( tbs_cert.version(), cms::cert::x509::Version::V3);
        assert_eq! ( tbs_cert.serial_number(), &SerialNumber::<Rfc5280>::new(&hex!("00B204C2BE3E0F7905"))?);
        assert_eq! ( tbs_cert.issuer(), &Name::from_str("CN=P-521 Test CA,O=ANSI,ST=Utah,C=US").unwrap());
        
        let not_before = cms::cert::x509::time::Time::UtcTime(UtcTime::from_unix_duration(Duration::new(1738092859, 0))?); // 2025-1-10 17:45:42
        let not_after = cms::cert::x509::time::Time::UtcTime(UtcTime::from_unix_duration(Duration::new(2053452859, 0))?); // 2035-1-8 17:45:42
        assert_eq! ( tbs_cert.validity(), &Validity::new(not_before, not_after));
        assert_eq! ( tbs_cert.subject(), &Name::from_str("CN=555-000-521,O=Utimaco,ST=Utah,C=US").unwrap());
        
        //todo!();
        //assert_eq! ( tbs_cert.subject(), vec![country, state, organization, common_name].into());

        assert_eq! ( tbs_cert.subject_public_key_info().algorithm, AlgorithmIdentifier{oid: ID_EC_PUBLIC_KEY, parameters: Some(Any::from(SECP_521_R_1))});
        assert_eq! ( tbs_cert.subject_public_key_info().subject_public_key.as_bytes().unwrap(), get_krd_1_priv().public_key().to_sec1_bytes().as_ref(), );

        assert_eq! ( tbs_cert.issuer_unique_id(), &None);
        assert_eq! ( tbs_cert.subject_unique_id(), &None);

        let subject = &tbs_cert.subject();
        
        // Extension 1 - CE_BASIC_CONSTRAINTS, ca = true
        let basic_contraints = BasicConstraints{ca: false, path_len_constraint: None};
        let mut basic_constraints_extension = basic_contraints.to_extension(&subject, &[])?;
        basic_constraints_extension.critical = false;

        // Extension 2 - ID_CE_AUTHORITY_KEY_IDENTIFIER, includes certificate issuer and serial number
        let issuer_public_key_hash = sha1::Sha1::digest(get_ca_cert().tbs_certificate().subject_public_key_info().subject_public_key.as_bytes().unwrap());
        let key_authority = AuthorityKeyIdentifier{key_identifier: Some(OctetString::new(issuer_public_key_hash.as_slice()).unwrap()), authority_cert_issuer: None, authority_cert_serial_number: None};
        let key_authority_extension = key_authority.to_extension(&subject, &[]).unwrap();
        
        // Extension 3 - ID_CE_SUBJECT_KEY_IDENTIFIER, hash of subject key 
        let public_key_hash = sha1::Sha1::digest(tbs_cert.subject_public_key_info().subject_public_key.as_bytes().unwrap());
        let subject_key_identifier = SubjectKeyIdentifier(OctetString::new(public_key_hash.as_slice()).unwrap());
        let subject_key_identifier_extension = subject_key_identifier.to_extension(&tbs_cert.subject(), &[]).unwrap();

        // Extension 4 - ID_CE_SUBJECT_ALT_NAME, 
        let subject_alternative_names = SubjectAltName(vec![GeneralName::IpAddress(OctetString::new(vec![192,168,15,89]).unwrap())]);
        let subject_alternative_names_extension = subject_alternative_names.to_extension(&subject, &[]).unwrap();
        
        // Verify all extensions 
        assert_eq!( tbs_cert.extensions(), Some(&vec![basic_constraints_extension, key_authority_extension, subject_key_identifier_extension, subject_alternative_names_extension]));
    }


    // Verify signature
    {
        assert_eq! ( krd_cert.signature_algorithm(), &AlgorithmIdentifier{oid: ECDSA_WITH_SHA_256, parameters: None});
        let signature = p521::ecdsa::Signature::from_der(krd_cert.signature().as_bytes().unwrap()).unwrap();
        let verifying_key = p521::ecdsa::VerifyingKey::from_affine(*get_ca_priv().public_key().as_affine()).unwrap();
        
        // By default rustcrypto ECDsa uses SHA512 for P521 keys
        // Use prehash, although it doesn't allow hashes less than half the size of EC field size.. pad it out
        let digest = Sha256::digest(krd_cert.tbs_certificate().to_der().unwrap());
        assert!(verifying_key.verify_prehash(&[[0u8;32].as_slice(), digest.as_slice()].concat(), &signature ).is_ok());
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq, der::Sequence )]
pub struct TR34Block {
    pub version: cms::content_info::CmsVersion,
    pub issuer_and_serial_number: cms::cert::IssuerAndSerialNumber,
    pub clear_key: der::asn1::OctetString,
    //pub attribute_header: OidAndAttributeHeader,
    //pub attribute_header: cms::cert::x509::attr::Attribute,
    pub attribute_header: OctetString,
}

#[test]
fn decode_awkb() -> Result<(), der::Error>{
    let awkb = base64::engine::general_purpose::STANDARD.decode(SAMPLE_AWKB2).unwrap();

    println! ( "outer_awkb_len={}", awkb.len());
    let cms = cms::content_info::ContentInfo::from_der(&awkb).unwrap();
    assert_eq! ( cms.content_type, ID_SIGNED_DATA);

    let signed_data= cms.content.decode_as::<cms::signed_data::SignedData>().unwrap();
    assert_eq!( signed_data.version, CmsVersion::V1);
    assert_eq!( signed_data.digest_algorithms, SetOfVec::try_from(vec![AlgorithmIdentifierOwned{oid: ID_SHA_512, parameters: None}]).unwrap() );

    println! ( "crls_len={}", signed_data.crls.to_der().unwrap().len());
    
    let Some(crls) = signed_data.crls else { panic! ( "missing crl" ) };
    assert_eq! ( crls.as_ref().len(), 1 );
    // Get first certificate list
    if let Some(cms::revocation::RevocationInfoChoice::Crl(crl1)) = crls.as_ref().get(0) 
    {
        // Validate signature on CRL
        let Some(signature) = crl1.signature.as_bytes() else { panic! ( "Missing signature on CRL")};
        let signature = p521::ecdsa::Signature::from_der(signature).unwrap();
        let digest = Sha256::digest(crl1.tbs_cert_list.to_der().unwrap());
        let verifying_key = p521::ecdsa::VerifyingKey::from_sec1_bytes(get_ca_cert().tbs_certificate().subject_public_key_info().subject_public_key.as_bytes().unwrap()).unwrap();
    
        assert_eq! ( crl1.signature_algorithm, AlgorithmIdentifier{oid: ECDSA_WITH_SHA_256, parameters: None});
        assert!(verifying_key.verify_prehash(&[[0u8;32].as_slice(), digest.as_slice()].concat(), &signature ).is_ok());

        //p521::ecdsa::Signature::from_der(crl1.signature.as_bytes().unwrap()).unwrap();
        //let signature2 = SignatureWithOid::<NistP521>::try_from(crl1.signature.as_bytes().unwrap()).unwrap();

        // let sig = SignatureWithOid::new_with_digest::<sha2::Sha256>(signature).unwrap();
        // let oid = sig.algorithm_identifier().unwrap();
        
        // println! ( "oid={:02X?}", oid);
        // println! ( "oid={:02X?}", ECDSA_WITH_SHA_256);
        
        {
            // Verify contents of CRL
            let tbs_cert_list = &crl1.tbs_cert_list;
            assert_eq!( tbs_cert_list.version, Version::V2 );
            assert_eq!( &tbs_cert_list.issuer, get_ca_cert().tbs_certificate().issuer());
            assert_eq!( tbs_cert_list.this_update, Time::UtcTime(UtcTime::from_unix_duration(Duration::from_secs(1738172052)).unwrap()));
            assert_eq!( tbs_cert_list.next_update, Some(Time::UtcTime(UtcTime::from_unix_duration(Duration::from_secs(1769708052)).unwrap())));
            assert_eq!( tbs_cert_list.crl_extensions, Some(vec![CrlNumber(der::asn1::Uint::new(&[1])?).to_extension(&crl1.tbs_cert_list.issuer, &[])?]));
            assert_eq!( tbs_cert_list.revoked_certificates, None);
            assert_eq!( tbs_cert_list.signature, AlgorithmIdentifier{oid: ECDSA_WITH_SHA_256, parameters: None});
        }
    }

    // Validate certificates
    let Some(certificates) = signed_data.certificates else { panic! ( "Missing certificates") };
    assert_eq! ( certificates.0.len(), 1);
    let Some(cms::cert::CertificateChoices::Certificate(cert)) = certificates.0.get(0) else { panic!("no regular certificate") };
    assert_eq!( cert.tbs_certificate(), get_kdh_signer_cert().tbs_certificate());
    assert_eq!( cert.signature_algorithm(), &AlgorithmIdentifier{oid:ECDSA_WITH_SHA_256, parameters: None });

    let Some(signer_info) = signed_data.signer_infos.0.get(0) else { panic! ( "Missing signer info")};

    assert_eq! ( signer_info.version, cms::content_info::CmsVersion::V1);
    assert_eq! ( signer_info.sid, cms::signed_data::SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber { issuer: get_kdh_signer_cert().tbs_certificate().issuer().clone(), serial_number: get_kdh_signer_cert().tbs_certificate().serial_number().clone() }));
    //assert_eq! ( signer_info.digest_alg, AlgorithmIdentifierOwned{oid: ID_SHA_512, parameters: None});
    assert_eq! ( signer_info.digest_alg, AlgorithmIdentifier{oid: Sha512::OID, parameters: None});
    assert_eq! ( signer_info.signature_algorithm, AlgorithmIdentifierOwned{oid: ECDSA_WITH_SHA_512, parameters: None});
    assert_eq! ( signer_info.unsigned_attrs, None);
    println! ( "sign_attr_len={}", signer_info.signed_attrs.to_der().unwrap().len());

    if let Some(signed_attrs) = &signer_info.signed_attrs {
        assert_eq! ( signed_attrs.len(), 4);
        assert_eq! ( signed_attrs.get(0), Some(&Attribute { oid: ID_CONTENT_TYPE, values: SetOfVec::try_from(vec![Any::encode_from(&ID_DATA).unwrap()]).unwrap()}));
        let signing_time = &UtcTime::from_date_time(DateTime::new(2025,1,29,18,24,45).unwrap()).unwrap();
        assert_eq!( signed_attrs.get(1), Some(&Attribute { oid: ID_SIGNING_TIME, values: SetOfVec::try_from(vec![Any::encode_from(signing_time).unwrap()]).unwrap()}));
        let key_block_header = OctetString::new(*b"D0038K1AD00N0200KC1001AF335324040206R1").unwrap();
        assert_eq! ( signed_attrs.get(2), Some(&Attribute { oid: ID_DATA, values: SetOfVec::try_from(vec![Any::encode_from(&key_block_header).unwrap()]).unwrap()}));
        let calc_dig_out = Sha512::digest(signed_data.encap_content_info.econtent.as_ref().unwrap().value());
        assert_eq!( signed_attrs.get(3), Some(&Attribute { oid: ID_MESSAGE_DIGEST, values: SetOfVec::try_from(vec![Any::encode_from(&OctetString::new(calc_dig_out.as_slice()).unwrap()).unwrap()]).unwrap()}));
    } else { panic! ( "missing attributes")};

    let signed_attrs_der = signer_info.signed_attrs.to_der().unwrap();
    let verifying_key = p521::ecdsa::VerifyingKey::from_sec1_bytes(get_kdh_signer_cert().tbs_certificate().subject_public_key_info().subject_public_key.as_bytes().unwrap()).unwrap();
    println! ( "sign_len={}", signer_info.signature.as_bytes().len());
    let signature = p521::ecdsa::Signature::from_der(signer_info.signature.as_bytes()).unwrap();
    assert!(verifying_key.verify(&signed_attrs_der, &signature ).is_ok()); 

    assert_eq! ( signer_info.signature.as_bytes().len(), 139);
    assert_eq! ( signed_data.encap_content_info.econtent_type, ID_DATA);
    decode_inner_awk(signed_data.encap_content_info.econtent.unwrap().value())
}

fn decode_inner_awk ( inner_der: &[u8]) -> Result<(), der::Error>
{

    println! ( "inner_awk_len={}", inner_der.len());

    //let inner_content = cms::content_info::ContentInfo::from_der ( inner_octetstring.as_bytes()).unwrap();
    let inner_content = cms::content_info::ContentInfo::from_der (inner_der).unwrap();
        
    assert_eq! ( inner_content.content_type, ID_ENVELOPED_DATA);
    let enveloped_data = inner_content.content.decode_as::<cms::enveloped_data::EnvelopedData>()?;

    assert_eq! ( enveloped_data.version, cms::content_info::CmsVersion::V2);
    assert_eq! ( enveloped_data.originator_info, None);
    assert_eq! ( enveloped_data.unprotected_attrs, None);

    assert_eq! ( enveloped_data.recip_infos.0.len(), 1);
    // Parse recipient infos and recover content encryption key


    let cek = if let Some(Kari(key_agree_recip_info)) = enveloped_data.recip_infos.0.get(0) 
    {
        assert_eq! ( key_agree_recip_info.version, cms::content_info::CmsVersion::V3);
        assert_eq! ( key_agree_recip_info.ukm, None);
        assert_eq! ( key_agree_recip_info.key_enc_alg, AlgorithmIdentifierOwned{oid: DH_SINGLE_PASS_STD_DH_SHA_512_KDF_SCHEME, parameters: Some(Any::encode_from(&AlgorithmIdentifierOwned{oid: ID_AES_256_WRAP, parameters: None}).unwrap()) });
    
        let encapsulated_kek = {
            let OriginatorKey(originator_key) = &key_agree_recip_info.originator else { panic! ( "missing originator key")};
            assert_eq! (originator_key.algorithm, AlgorithmIdentifierOwned{oid: ID_EC_PUBLIC_KEY, parameters: None} );
            originator_key.public_key.as_bytes().unwrap()
        };

        // Should only be one recipient key only
        assert_eq! ( key_agree_recip_info.recipient_enc_keys.len(), 1);
        let encrypted_cek = if let Some(recipient_enc_key) =  key_agree_recip_info.recipient_enc_keys.get(0) {
            println! ( "rid_len={}", recipient_enc_key.rid.to_der().unwrap().len());

            if let KeyAgreeRecipientIdentifier::IssuerAndSerialNumber(rid) = &recipient_enc_key.rid {
                assert_eq! ( &rid.issuer, get_krd_1_cert().tbs_certificate().issuer());
                assert_eq! ( &rid.serial_number, get_krd_1_cert().tbs_certificate().serial_number());
            } else { panic!("unmatched enum") };
            recipient_enc_key.enc_key.as_bytes()
        } else { panic! ( "Missing recipient")};

        
        // Decapsulate key encrypting key
        let mut decapsulator = DhSinglePassStdDhSha512KdfScheme::<_,U32>::new_decapsulator(get_krd_1_priv());
        let ecc_shared_info = EccCmsSharedInfo{ key_info: AlgorithmIdentifierOwned { oid: ID_AES_256_WRAP, parameters: None }, entity_u_info: key_agree_recip_info.ukm.clone(), supp_pub_info: OctetString::new(256u32.to_be_bytes()).unwrap() };
        //decapsulator.set_kdf(EcCombinerX963::new_with_salt(&ecc_shared_info.to_der().unwrap()));
        decapsulator.set_kdf(X963Kdf::new_with_salt(&ecc_shared_info.to_der().unwrap()));

        //let kek = decapsulator.decapsulate(&GenericArray::from_slice(encapsulated_kek)).unwrap();
        let kek = decapsulator.decapsulate(encapsulated_kek.try_into().unwrap()).unwrap();
        let decryptor = AesKw::<aes::Aes256>::new(&kek);
        
        // Decrypt content encryption key
        decryptor.unwrap_fixed_key::<U32>(&Array::try_from(encrypted_cek).unwrap()).unwrap()
    } else {panic! ( "missing recip_info")};

    // Decrypt content
    let tr34block = {
        let encrypted_content = enveloped_data.encrypted_content;
        
        assert_eq! ( encrypted_content.content_type, ID_DATA);
        assert_eq! ( encrypted_content.content_enc_alg, AlgorithmIdentifierOwned{oid: ID_AES_256_CBC, parameters: Some(Any::encode_from(&OctetString::new(hex!("F8F75CF4333C744027B74490A64CA6E7").to_vec()).unwrap())?)});
        
        //let decryptor3 = cbc::Decryptor::<aes::Aes256>::new(cek.try_into().unwrap()GenericArray::from_slice(&cek), GenericArray::from_slice(encrypted_content.content_enc_alg.parameters.unwrap().value()));
        let decryptor3 = cbc::Decryptor::<aes::Aes256>::new(cek.as_slice().try_into().unwrap(), encrypted_content.content_enc_alg.parameters.unwrap().value().try_into().unwrap());
        //let plaintext = decryptor3.decrypt_padded_vec::<cipher::inout::block_padding::Pkcs7>(encrypted_content.encrypted_content.unwrap().as_bytes()).unwrap();
        let mut encrypted_content = encrypted_content.encrypted_content.unwrap().as_bytes().to_vec();
        let plaintext = decryptor3.decrypt_padded::<cipher::inout::block_padding::Pkcs7>(&mut encrypted_content).unwrap();
        println! ( "plaintext={:02X?}", plaintext);
        //assert! ( plaintext == b"Hello World\r\n" );
        TR34Block::from_der(&plaintext).unwrap()
    };

    assert_eq!( tr34block.version, CmsVersion::V0);
    assert_eq!( &tr34block.issuer_and_serial_number.issuer, get_ca_cert().tbs_certificate().subject());
    assert_eq!( &tr34block.issuer_and_serial_number.serial_number, get_kdh_signer_cert().tbs_certificate().serial_number());
    assert_eq!( tr34block.attribute_header.as_bytes(), b"D0038K1AD00N0200KC1001AF335324040206R1");
    assert_eq!( tr34block.clear_key.as_bytes(), &hex!("CE5785F04D52B36CC35855451C183A3365FD7361A918A2195CC6F8682C21B996"));

    Ok(())
}


#[test]
fn decode_awkb2() -> Result<(), der::Error>{
    let awkb = base64::engine::general_purpose::STANDARD.decode(SAMPLE_AWKB2).unwrap();
    let awkb = TR34KeyToken::from_der(&awkb).unwrap();

    let verify_kdh_1_openssl = TR34VerifyOpenssl::new ( 
        | id| {
            let cms::signed_data::SignerIdentifier::IssuerAndSerialNumber(signer_issuer_and_serial_number) = id else {
                panic! ( "Unhandled enum type")
            };
            
            let kdrd_cert = <cms::cert::x509::Certificate as der::Decode>::from_der(&get_kdh_signer_cert().to_der().unwrap()).unwrap();
            assert! ( &signer_issuer_and_serial_number.issuer == kdrd_cert.tbs_certificate().issuer());
            assert! ( &signer_issuer_and_serial_number.serial_number == kdrd_cert.tbs_certificate().serial_number());

            return get_kdh_signer_pub_openssl();
        }
    );

    assert! ( awkb.verify_signature(verify_kdh_1_openssl) == true);

    let decrypt_using_krd = TR34DecryptOpenssl::new ( 
        | id| {
        assert! ( id == &get_krd_1_issuer_and_serial());
        return get_krd_1_priv_openssl();
    });

    let de = awkb.decrypt(decrypt_using_krd);
    assert! ( de.is_ok() );

    let tr34block = TR34Block::from_der(&de.unwrap()).unwrap();
    println! ( "result={:02X?}", tr34block);
    assert_eq!( tr34block.version, CmsVersion::V0);
    assert_eq!( &tr34block.issuer_and_serial_number.issuer, get_ca_cert().tbs_certificate().subject());
    assert_eq!( &tr34block.issuer_and_serial_number.serial_number, get_kdh_signer_cert().tbs_certificate().serial_number());
    assert_eq!( tr34block.attribute_header.as_bytes(), b"D0038K1AD00N0200KC1001AF335324040206R1");
    assert_eq!( tr34block.clear_key.as_bytes(), &hex!("CE5785F04D52B36CC35855451C183A3365FD7361A918A2195CC6F8682C21B996"));
    Ok(())
}



#[test]
fn build_and_verify() {
     
    let signer_using_kdh_openssl = keyblock::tr34openssl::TR34SignOpenssl::new ( 
        get_kdh_signer_priv_openssl(), get_kdh_issuer_and_serial() );
    let encrypt_using_krd_openssl = keyblock::tr34openssl::TR34EncryptOpenssl::new ( 
            get_krd_1_pub_openssl(), get_krd_1_issuer_and_serial() );
        
    let built2 = keyblock::tr34::TR34KeyToken::build (
            &get_kdh_issuer_and_serial(), 
            "A02560000000".as_bytes(), 
            &[4u8;16], 
            Some(&[7u8;10]),
            encrypt_using_krd_openssl, 
            signer_using_kdh_openssl).unwrap();
    
    assert! ( built2.get_random_number().unwrap() == [7u8;10]);

    let verify_kdh_1_openssl = TR34VerifyOpenssl::new ( 
        | id| {
            let cms::signed_data::SignerIdentifier::IssuerAndSerialNumber(signer_issuer_and_serial_number) = id else {
                panic! ( "Unhandled enum type")
            };
            
            let kdrd_cert = <cms::cert::x509::Certificate as der::Decode>::from_der(&get_kdh_signer_cert().to_der().unwrap()).unwrap();
            assert! ( &signer_issuer_and_serial_number.issuer == kdrd_cert.tbs_certificate().issuer());
            assert! ( &signer_issuer_and_serial_number.serial_number == kdrd_cert.tbs_certificate().serial_number());

            return get_kdh_signer_pub_openssl();
        }
    );

    assert! ( built2.verify_signature(verify_kdh_1_openssl) == true);


    let decrypt_using_krd = TR34DecryptOpenssl::new ( 
        | id| {
        assert! ( id == &get_krd_1_issuer_and_serial());
        return get_krd_1_priv_openssl();
    });

    let de = built2.decrypt(decrypt_using_krd);
    assert! ( de.is_ok() );

}