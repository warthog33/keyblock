use aead::KeyInit;
use base64::Engine;
use keyblock::{OptionalKeyBlockId, tr34::{TR34KeyToken, TR34Signed}, tr34openssl::{TR34DecryptOpenssl, TR34VerifyOpenssl}};
use hex_literal::hex;
use openssl::{bn::BigNum, ec::{EcGroup, EcKey}, nid::Nid, pkey::PKey};
use p256::elliptic_curve::PrimeField;

const RSA_SAMPLE_KEY_BLOCK: &str = "-----BEGIN KTKDH_2Pass PEM File-----\n\
        MIIEzAYJKoZIhvcNAQcCoIIEvTCCBLkCAQExDzANBglghkgBZQMEAgEFADCCAocG\n\
        CSqGSIb3DQEHA6CCAngwggJ0AgEAMYIBrjCCAaoCAQAwVDA8MQswCQYDVQQGEwJC\n\
        RTENMAsGA1UEChMEbmV4bzEeMBwGA1UEAxMVTmltYnVzMjAwMS1TTjAwMDAwODUx\n\
        AhQKmu4+t8wvqHNuvrSbnVuDsqngEjBLBgkqhkiG9w0BAQcwPqAPMA0GCWCGSAFl\n\
        AwQCAQUAoRwwGgYJKoZIhvcNAQEIMA0GCWCGSAFlAwQCAQUAog0wCwYJKoZIhvcN\n\
        AQEJBIIBACATn1nMKjQAyiEofB9j0/582KqvfuF76uglYMq68+VMA2UTtNHy6aCt\n\
        x1bFL2yMUoQ/m9Z7CHnAK1mKD37e6PtowzFGQylGMzroQ1Ceb6M7o8gqXZ9f2yPm\n\
        GC0OX9etqtLBX2UQ98SNSYMpx2LAAA2QbBrw2BcVxHd8DEwDdCSiVJ4qLwKLpAyu\n\
        vezTiIIe/ATFLX78xxr9vbz8Q4rWy0qj/nPkIM9fo6KQdJ1V8OuFHrGuBg81SNnb\n\
        1+3dzMtjlS6dlNp0JMNA7K543yetS9xJeKVnZtD1pZ5jvdcUissI42lKwdCg4P8P\n\
        h/41V4MpoLq3rUcKDAVvy/wdQPPj0sMwgbwGCSqGSIb3DQEHATAUBggqhkiG9w0D\n\
        BwQIonu0bRwwbgmAgZj/0EAX6bII1Wkph39TH3At6vdAKRYhcZbzW4lcdn829Ehl\n\
        AWJd8lGGlrl2aV4o8MkGL0jiTFOUAg5meZDzkPv5O6qkWgUh16nKTEimhstcjpQ0\n\
        fZ2Vpv0evwqia39hFQIr4iQc8TWEmlc88I4Z6hCv661ts7R/DPMtX+wetyhaC4dH\n\
        w0agWWOMs55S7FdGvL7ECIQlUdgPgTGCAhYwggISAgEBMFowQjELMAkGA1UEBhMC\n\
        QkUxDTALBgNVBAoTBG5leG8xJDAiBgNVBAMTG25leG8tS2V5SW5qZWN0aW9uU2Vy\n\
        dmVyLVRNMQIUCV0Roz+UTgA0ejlZZgPTGj6rbqkwDQYJYIZIAWUDBAIBBQCggY4w\n\
        GAYJKoZIhvcNAQkDMQsGCSqGSIb3DQEHAzAfBgkqhkiG9w0BBwExEgQQQjAwMTZL\n\
        MVREMDBOMDAwMDAgBgoqhkiG9w0BCRkDMRIEEFNnViDTEghQZ9aUMfrWrCEwLwYJ\n\
        KoZIhvcNAQkEMSIEIKuta5Wej8QlL+U3ao7X2sfhmUFKQdbFtwW0brNdwinuMA0G\n\
        CSqGSIb3DQEBCwUABIIBAAzBMaYR5ZZpdaCi7iCoL9TcxNlcTNV7yg3z3KbOy1Qi\n\
        iylSZcPcuNGKNrYZhwhZBLMCU1BLCPl7/zko5R6TAvu5HY7KOTz5D9tBgsoFVm55\n\
        Je9O7cMg6jAaEYrfEDUFD6Bdk/7Wkh4JsIOMfbzrHMLXWybUT9nO8WVE/65m/cfx\n\
        fI6LkTbAzQqzO0fRO6WNkDUiBReu/AnUMzG+DZvWdxnA4RABlYvnb1h9TZBI+Az3\n\
        OQpTR9y1ne83KZLOdF4csYWbx9CVx0MeQCgebq/iDrpiQagVohcUlxHLsV91W5dN\n\
        0FCrJnD+u3zmQRET2Upv2z3fE+7Dg29B2S3yxcgrUvg=\n\
        -----END KTKDH_2Pass PEM File-----";

#[test]
fn decrypt_rsa_awkb2() -> Result<(), der::Error>
{
    // Has the same subject name as the decryption key, but a different modulus
    let _device_cert = "-----BEGIN CERTIFICATE-----\n\
        MIIESTCCAjGgAwIBAgIBAzANBgkqhkiG9w0BAQsFADA1MSQwIgYDVQQDDBtOZXhv\n\
        IFRlc3QgUEtJIFNlcnZlciBTdWIgQ0ExDTALBgNVBAoMBE5leG8wHhcNMTgxMjA2\n\
        MTQ0MTA0WhcNMTkxMjA2MTQ0MTA0WjA8MR4wHAYDVQQDDBVOaW1idXMyMDAxLVNO\n\
        MDAwMDA4NTExDTALBgNVBAoMBE5leG8xCzAJBgNVBAYTAkJFMIIBIjANBgkqhkiG\n\
        9w0BAQEFAAOCAQ8AMIIBCgKCAQEAqXcAqnabwBOETIs+dHhXRIsOH0j6j6TkyBlR\n\
        u6QxyqpDgMk6i5wPShgg7R66Io762I5jXZu6UKwC42U/1gnmnx8ts0rQ8MOzjfCO\n\
        i7h+ToLsMKqAQP3x4SvT+XaXeX61aDBhLB4WTomeOAGTuf3fK182OVUbJ3DVpzHS\n\
        FhWtYWU2WYewP2/7VLRG2d5sPLwM3wqIZ3aQydcNOdpznCfCNHiEdC2BhTGHaoQj\n\
        gp5KfGdS//godVIff2H4z2Fz6k1+Xd8TEr6Hc0u2PDgK3UBTYpVvar1iR39wY5zg\n\
        xfY69QlKPp0ZLMhW0kScTcO6of64qSJqxjpFD1midLVN/6jQ+QIDAQABo10wWzAM\n\
        BgNVHRMBAf8EAjAAMB0GA1UdDgQWBBR9dNFZbt9PE4j+Ya/1YrvWpj+vyjAfBgNV\n\
        HSMEGDAWgBTUALFfC1fjtd1ubCsAQe7gWNPATjALBgNVHQ8EBAMCBsAwDQYJKoZI\n\
        hvcNAQELBQADggIBADpqXwzELOUPdhPJkFRY+K/DjBOHbIAbha5Umh+KjVf+vAY1\n\
        +HY3ovqoC2cNxHq8gt6q/KSvfy143WgYCS2d46uZ+iKJxsYKHB+4wvZ5sF14MH+b\n\
        ZU8T5SXMaTps0P8uJi+x2L4S9/kBGzw1DGt9C+Vb3DCX5Vtsdvpt6K6Z96NvGQ8Z\n\
        1tikK/m8iDva3L7N04gaKjMtoXXD3hsf42KE9asWa2SvbYZv/3d+a+8bfLVhvUHH\n\
        9NASHIEJwcBhAKMKVL+3ZJadNLDhlA1WehYj0Zau42oKB43/yV1GUo5/Z84dE66s\n\
        A2/8kuvgq7TyN3VYbRvAQI3P8RIKPRZyGM8loqwU0Ab6bKPrFNYUdz087bu2DCT4\n\
        OjQFkwFB9Q8fz4s7l/uovxIPzVdjgYmK29kcfH63/5c8GtIKJxXbxsLueSfrRZPN\n\
        TXY5IoW6XrpSt2H1GOnZ0y3yUZhKYcbDilhl29tn7yVqd/JvxcyRalTZT0aAjQ2X\n\
        YLA2EdKEIrnvcImyrE8rq5ppMd6+ZqL5TCNZ3wYuYBG8JfVcekNnEi7pJO0DsH+L\n\
        WJNfVOJmGkjw4r9j3fueza1YEfrTmYOofiOBev7dNiSGLM9aE9lfNPFVGcgjERQk\n\
        ifH+2FwqBJWvS5j+sIXbj4yiTssWnlrq7Dy+Kvc0qRYPqYK/YADBXReTuTMO\n\
        -----END CERTIFICATE-----";

    let random_number = hex!("53675620D312085067D69431FAD6AC21");
       

    let rsa_enc_mod = hex!("E0A258BA99AB65A891B3A643A022DA73C2A7E742EDF3676F6E5222A1D171
        2714AB63E4B864A897DC03F2F6DC479CE059CE03558735F4E9007B7F60D4
        6040D5F861545EAA3E78E8A74B52575EF6FA4C2DC2C61104409E572D9856
        DF15471DA5C27BDDC68C32C98F10ACE63AFDED242B8727A55CAD9C2BEDBC
        C50ABCB943943FE8E20ACC151253C161C71B0A972B45173F72642D9A1420
        EF208DF64FEDE0576C40FC182BEAAE4DA1D0FC2877866FB87AD6361781B1
        9821A1DE1362949843884B6B7E11F7E6337E31496771347A109EB31BB181
        BAA43330CD2018CAAF90E5A74E84796D19F36DF019682E6A0EFA2D82D1A9
        9A8D034A0F41D653FD76124A018FD6C1");
    let rsa_enc_pub_exp = hex!("010001");
    let rsa_enc_priv_exp = hex!("57612F6C9E9C1A7640FF05DCE66CC857215018D863213C8A0EFAEA37D1F5
        D702E64C7C4AF1F4D6E5A1AFA0313DB61B5B3394FE6F13210A85C2846111
        1BC3FCB79A7CAC3A4304DB53402C6E8A253E65E5A30F52CD39A99E35C13D
        8197904B4B10650876D45069313A8657247964069EDBFB230AF3097DD903
        860E502D2CC97D360A2C003EFD6DBD2598DA389D6FD4F7095EE3DD1AF0A7
        65DC54AC1DB7901109C88BB446008E152CED91C557AFC3CA4EDD075C91FA
        7498CB58D308373AC951327334321D15A300F38766BABE26EE7527D4FD50
        18584121C5EA570C813BAFE7A3AE9D594E57E9BB34D6708A2C9095A0EA05
        2075D6A71414FFAC6FD60037B7561AF1");

    let rsa_enc_priv = openssl::rsa::RsaPrivateKeyBuilder::new(BigNum::from_slice(&rsa_enc_mod).unwrap(), BigNum::from_slice(&rsa_enc_pub_exp).unwrap(), BigNum::from_slice(&rsa_enc_priv_exp).unwrap()).unwrap().build();
    let rsa_enc_pub = openssl::rsa::Rsa::from_public_components(BigNum::from_slice(&rsa_enc_mod).unwrap(), BigNum::from_slice(&rsa_enc_pub_exp).unwrap()).unwrap();
    assert_eq!( rsa_enc_priv.e(), rsa_enc_pub.e());
    assert_eq!( rsa_enc_priv.n(), rsa_enc_pub.n());

    // let device_cert = openssl::x509::X509::from_pem(device_cert.as_bytes()).unwrap();
    // let device_pub = device_cert.public_key().unwrap().rsa().unwrap();
    // println! ( "device_cert common={:?}", device_cert.subject_name());
    // println! ( "device_cert pub_mod={:02X?}", device_cert.public_key().unwrap().rsa().unwrap().n());
    //assert_eq! ( rsa_enc_priv.n(), device_pub.n());

    let awkb = pem::parse(RSA_SAMPLE_KEY_BLOCK).unwrap();
    let awkb = TR34KeyToken::from_der(&awkb.contents()).unwrap();

    assert_eq!( awkb.get_random_number().unwrap(), random_number);
    assert_eq!( awkb.get_key_block_header().unwrap(), b"B0016K1TD00N0000");

    let decrypt_using_krd = TR34DecryptOpenssl::new ( 
        | id| {
        println! ( "id={:02X?}", id);
        //let cms::cert::IssuerAndSerialNumber(isn) = id else{ panic! ( "Unexpected")};
        //println! ( "isn.issuer={:02X?}", id.issuer.unwrap());
        // //let RelativeDistinguishedName(rdn) = isn.issuer.0.get(0).unwrap() else { panic! ( "Unexpected")};02
        println! ( "rdn={:02X?}", id.issuer.common_name()); //.0.get(0).unwrap().0.get(0).unwrap().value.decode_as::<PrintableString>());
        println! ( "rdn={:02X?}", id.issuer.country()); //.0.get(1).unwrap().0.get(0).unwrap().value.decode_as::<PrintableString>());
        println! ( "rdn={:02X?}", id.issuer.organization_unit()); //.0.get(2).unwrap().0.get(0).unwrap().value.decode_as::<PrintableString>());
        //assert! ( id == &get_krd_1_issuer_and_serial());
        //return get_krd_1_priv_openssl();
        PKey::from_rsa(rsa_enc_priv.clone()).unwrap()
        //PKey::from_rsa(device_pub.clone()).unwrap()
        //rsa_priv.into()
    });

    let plaintext_key_value = awkb.get_plaintext_key2(decrypt_using_krd).unwrap();

    //println! ( "key={:02X?}", plaintext_key_value);
    assert_eq!( plaintext_key_value.as_slice(), &hex!("37233E890B0104E9BC943D0E45EAE5A7"));
    Ok(())
}




#[test]
fn verify_rsa_awkb2() -> Result<(), der::Error>
{
    // let rsa_sig_mod = hex!("A97700AA769BC013844C8B3E747857448B0E1F48FA8FA4E4C81951BBA431
    //     CAAA4380C93A8B9C0F4A1820ED1EBA228EFAD88E635D9BBA50AC02E3653F
    //     D609E69F1F2DB34AD0F0C3B38DF08E8BB87E4E82EC30AA8040FDF1E12BD3
    //     F97697797EB56830612C1E164E899E380193B9FDDF2B5F3639551B2770D5
    //     A731D21615AD6165365987B03F6FFB54B446D9DE6C3CBC0CDF0A88677690
    //     C9D70D39DA739C27C2347884742D818531876A8423829E4A7C6752FFF828
    //     75521F7F61F8CF6173EA4D7E5DDF1312BE87734BB63C380ADD405362956F
    //     6ABD62477F70639CE0C5F63AF5094A3E9D192CC856D2449C4DC3BAA1FEB8
    //     A9226AC63A450F59A274B54DFFA8D0F9");
    // let rsa_sig_pub_exp = hex!("010001");
    // let rsa_sig_prv_exp = hex!("037CFC9985A97D11A9C67D9342887B9B609560D57ABADC350D5D600E51B9
    //     E8A70A8EAB15B66BF6F09A808B00F7E9E0318FA596AC059997318339B50A
    //     D4580DD436AB1526B418509EF08C041322300F63A882F3EF81E6F8449F47
    //     54BA3931FA06B7E74F08BE71CD1A0E14AF0BA0677661892B2F90EDE728EE
    //     6CEB9C9C71C3C8DE68E2ACBAC6A58293B1F7B02F4F6832F165B22B0BA3EF
    //     CE84479F921831C8AD161AC4F0BE29666BC1C706BEDA8646C3AF41DF0259
    //     3E4DBD087B6C6456BE68DAC652537FAC6D16F23EE133C53DE8FF63BD4EBF
    //     980E7C7D2DFC9A3705CEB76ACE6AB25A86DDBF75613346947E45FC2C52E3
    //     7D87DF10B340CAD49A501EFF44DB0C35");

    

    // let root_mod = hex!("CE1149A0FD49A690FF5BF2A6294DE51255636D6EEBDF5EC9C8AFDD279439
    //     0AEAB82326CD4123594EA94E23CC4AA7CA99505525F9E2EBC0F776DBDFAE
    //     AF2E8929F475D4ABB5F3720378DCBD357A27E42005EBC1CFA97C4991E1D1
    //     C9FCC3D9F38B1F17793D8A2F9DA673D745342BD3E304A1530EE903EF9ADA
    //     6C49C23371889F811C146B004B9EAFFE390E33283C0A2D5073128E085B6D
    //     78F7149FC05484DCCE9265C5D9D5B8CCAC98DC826E2D63D913ABA51F7474
    //     285EBAF291881266B5BAB75506B86DE029B5DC9AA0920EC69DB46A8E070E
    //     31CDF4010635EE7E4B8FA72269704FBAC01DFCBF111B96D3ADFDD1C7DAFC
    //     82DA8B4077BA0483010FDC2B30DA1296F1F8A94DF160311054536D9B3337
    //     3F4D71557338723CEB14B46C54523291DF9D1BA2321F741852A429B2B49B
    //     DE1871ADFAA67C12E2F8803B08B4DC93C35FC8266FC468A58D837B990D4A
    //     2DA3523DC3507E2DB18BEE35389EE115C09B701BC81B23DFFDE2C794A10A
    //     F7258AFF7DE9ECB611E71FCD4AB9127D042476A599178863D5B949D44937
    //     E8C4B7313BF3E2EFDEA32D9B26B4A6EEACA6C8BA66769F1CE93015E5410D
    //     956D16474BC7DE8A499EE0341861E72A67CBF0D6A8EB26C91CD6CD732454
    //     5601C789624AAF7D7502AC605B6BF139F06A313F745A24627E17DE88305F
    //     61CAB4D1EC7C3D467A60AC91A0D46590D906C6B02A8E8CD9C2C7891D6320
    //     0D41");
    
    let rsa_key_injection_server_signing_cert = "-----BEGIN CERTIFICATE-----\n\
        MIIETzCCAjegAwIBAgIBATANBgkqhkiG9w0BAQsFADA1MSQwIgYDVQQDDBtOZXhv\n\
        IFRlc3QgUEtJIFNlcnZlciBTdWIgQ0ExDTALBgNVBAoMBE5leG8wHhcNMTgxMjA2\n\
        MTQzNzQ2WhcNMTkxMjA2MTQzNzQ2WjBCMSQwIgYDVQQDDBtuZXhvLUtleUluamVj\n\
        dGlvblNlcnZlci1UTTExDTALBgNVBAoMBE5leG8xCzAJBgNVBAYTAkJFMIIBIjAN\n\
        BgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA54VnUeyAdRF2BCE9xKPN1dWcpPEY\n\
        i9I26HdBynavlMiM64oqX+nVjzjK9GSub5we4kgEuq1viII7KP6j2RXv2g781x5I\n\
        e2QHDftxrIvzO+jtaj7oMits4wt0rQ59M/zh+Atwoz7f2b321tiuqc88zHxAhtQg\n\
        xJNFweuFQnWEnlFleBGx2hvSVePvG07wTt0becmABTieQuOTjPi3qATcdebvuHI5\n\
        Y13wekEiB5KFg2InIEOqZpRt2/MZDsJAa4fXIkGc8ND3C//MAPJOPS/fZaXmokoT\n\
        veH/JjdABhrougwYSNknPdymFp2h9klU8Yh5ZLG38HfAkjr0MABDbMBjHQIDAQAB\n\
        o10wWzAMBgNVHRMBAf8EAjAAMB0GA1UdDgQWBBQJXRGjP5ROADR6OVlmA9MaPqtu\n\
        qTAfBgNVHSMEGDAWgBTUALFfC1fjtd1ubCsAQe7gWNPATjALBgNVHQ8EBAMCBsAw\n\
        DQYJKoZIhvcNAQELBQADggIBAGPBX2VxMk9R3me19VBc+XYQy/O7vOr4KZ6KzA4J\n\
        r9hB7M6WG5S0IO1XtHrgzczDwfutYdX1tad945nORRsafajbMchkbQtSDnTjbdyu\n\
        yCdCcR8nlhAUOpIcYYufYZOFbuGWrWASXLDKnnmEslrnA0Wfh5IMBnMRVM6CKaCJ\n\
        Cnf835bCO21JFfj/XDCI2dk5wpmWUqy6RWJIFXu8W8HzRLS+QSr1DOCnDKXHMJPq\n\
        8razQRFGfQEZ1ZRpPRzv5uCeAv1SDOX/AvEQGZ9xWQ5nkPDdcD8eudbNVGZUvY8I\n\
        esen91svak2gLmQRHgT5J6fFqBnlqu1mu7ZjryMGJ3qqLpOFg7RhKMwZ5kG7U7wj\n\
        mg33c1GqbQwogv5ny+PHyKAYaNXVAo7j6L/qCU42AtMC64aL+t+pC0Y1jZQvGhJx\n\
        Sg49F14d0rzaWYPFzzpU4k48hWfCLE6xKAQhni5W3RAjUFnV5HZRmChY9dYqeSm6\n\
        qZywGhm84QylhVHuMH3Q94ArryuxBz7/Ui/Af2lD7RctILqI/B5TRsgxyDgs+rnw\n\
        IEWRLON91aW0c7B9SiQn13mDdBsa8NV91bD+a6pKF8sV/aEAPl547MoqT4WjsY6Y\n\
        V8249CZPMTXOE67mQhP+26jtyWv4jfHljMUl6KKIlm063kEkTI58kekYUTQ2rZvG\n\
        JWd4\n\
        -----END CERTIFICATE-----";
    // let cert_der = hex!("3082044930820231A003020102020103300D06092A864886F70D01010B0
    //     50030353124302206035504030C1B4E65786F205465737420504B492053
    //     657276657220537562204341310D300B060355040A0C044E65786F301E1
    //     70D3138313230363134343130345A170D3139313230363134343130345A
    //     303C311E301C06035504030C154E696D627573323030312D534E3030303
    //     030383531310D300B060355040A0C044E65786F310B3009060355040613
    //     02424530820122300D06092A864886F70D01010105000382010F0030820
    //     10A0282010100A97700AA769BC013844C8B3E747857448B0E1F48FA8FA4
    //     E4C81951BBA431CAAA4380C93A8B9C0F4A1820ED1EBA228EFAD88E635D9
    //     BBA50AC02E3653FD609E69F1F2DB34AD0F0C3B38DF08E8BB87E4E82EC30
    //     AA8040FDF1E12BD3F97697797EB56830612C1E164E899E380193B9FDDF2
    //     B5F3639551B2770D5A731D21615AD6165365987B03F6FFB54B446D9DE6C
    //     3CBC0CDF0A88677690C9D70D39DA739C27C2347884742D818531876A842
    //     3829E4A7C6752FFF82875521F7F61F8CF6173EA4D7E5DDF1312BE87734B
    //     B63C380ADD405362956F6ABD62477F70639CE0C5F63AF5094A3E9D192CC
    //     856D2449C4DC3BAA1FEB8A9226AC63A450F59A274B54DFFA8D0F9020301
    //     0001A35D305B300C0603551D130101FF04023000301D0603551D0E04160
    //     4147D74D1596EDF4F1388FE61AFF562BBD6A63FAFCA301F0603551D2304
    //     1830168014D400B15F0B57E3B5DD6E6C2B0041EEE058D3C04E300B06035
    //     51D0F0404030206C0300D06092A864886F70D01010B050003820201003A
    //     6A5F0CC42CE50F7613C9905458F8AFC38C13876C801B85AE549A1F8A8D5
    //     7FEBC0635F87637A2FAA80B670DC47ABC82DEAAFCA4AF7F2D78DD681809
    //     2D9DE3AB99FA2289C6C60A1C1FB8C2F679B05D78307F9B654F13E525CC6
    //     93A6CD0FF2E262FB1D8BE12F7F9011B3C350C6B7D0BE55BDC3097E55B6C
    //     76FA6DE8AE99F7A36F190F19D6D8A42BF9BC883BDADCBECDD3881A2A332
    //     DA175C3DE1B1FE36284F5AB166B64AF6D866FFF777E6BEF1B7CB561BD41
    //     C7F4D0121C8109C1C06100A30A54BFB764969D34B0E1940D567A1623D19
    //     6AEE36A0A078DFFC95D46528E7F67CE1D13AEAC036FFC92EBE0ABB4F237
    //     75586D1BC0408DCFF1120A3D167218CF25A2AC14D006FA6CA3EB14D6147
    //     73D3CEDBBB60C24F83A3405930141F50F1FCF8B3B97FBA8BF120FCD5763
    //     81898ADBD91C7C7EB7FF973C1AD20A2715DBC6C2EE7927EB4593CD4D763
    //     92285BA5EBA52B761F518E9D9D32DF251984A61C6C38A5865DBDB67EF25
    //     6A77F26FC5CC916A54D94F46808D0D9760B03611D28422B9EF7089B2AC4
    //     F2BAB9A6931DEBE66A2F94C2359DF062E6011BC25F55C7A4367122EE924
    //     ED03B07F8B58935F54E2661A48F0E2BF63DDFB9ECDAD5811FAD39983A87
    //     E23817AFEDD3624862CCF5A13D95F34F15519C82311142489F1FED85C2A
    //     0495AF4B98FEB085DB8F8CA24ECB169E5AEAEC3CBE2AF734A9160FA982B
    //     F6000C15D1793B9330E");

    // let root_exp = hex!("010001");
    // let rsa_sig_pub = openssl::rsa::Rsa::from_public_components(BigNum::from_slice(&rsa_sig_mod).unwrap(), BigNum::from_slice(&rsa_sig_pub_exp).unwrap()).unwrap();
    // let rsa_sig_priv = openssl::rsa::RsaPrivateKeyBuilder::new(BigNum::from_slice(&rsa_sig_mod).unwrap(), BigNum::from_slice(&rsa_sig_pub_exp).unwrap(), BigNum::from_slice(&rsa_sig_prv_exp).unwrap()).unwrap().build();

    // let signing_cert = openssl::x509::X509::from_pem(device_cert.as_bytes()).unwrap();
    // println! ( "signing_cert common={:?}", signing_cert.subject_name());

    let key_injection_server_signing_cert = openssl::x509::X509::from_pem(rsa_key_injection_server_signing_cert.as_bytes()).unwrap();
    println! ( "issuer={:?}", key_injection_server_signing_cert.issuer_name());
    //let rsa_root_pub = openssl::rsa::Rsa::from_public_components(BigNum::from_slice(&root_mod).unwrap(), BigNum::from_slice(&root_exp).unwrap()).unwrap();
    // assert_eq!( rsa_sig_priv.e(), rsa_sig_pub.e());
    // assert_eq!( rsa_sig_priv.n(), rsa_sig_pub.n());
    //assert_eq! ( key_injection_server_signing_cert.verify(&PKey::from_rsa(rsa_sig_pub).unwrap()).unwrap(), true);

    let key_injection_server_public_key = key_injection_server_signing_cert.public_key().unwrap();
    //assert_eq! (rsa_sig_priv.public_key_to_der().unwrap(), rsa_sig_cert.public_key().unwrap().public_key_to_der().unwrap());
    // println!("rsa_sig_cert_issuer_and_serial={:02X?}", rsa_sig_cert.issuer_name());
    // println!("rsa_sig_cert_subject_name={:02X?}", rsa_sig_cert.subject_name());
    // println!("rsa_sig_cert_sign=({:?}){:02X?}", rsa_sig_cert.signature().len(), rsa_sig_cert.signature().as_slice());
    // //println! ( "rsa_sig_pub={:02X?}", rsa_sig_cert.public_key().unwrap().public_key_to_der());
    // let mut to = [0u8;512];
    // rsa_root_pub.public_encrypt(rsa_sig_cert.signature().as_slice(), &mut to, Padding::NONE).unwrap();
    // println!("decrypted_sig={:02X?}", to);

    // let cert2 = openssl::x509::X509::from_der(&cert_der).unwrap();
    // println! ("cert2.issuer={:?}", cert2.issuer_name());
    // println! ("cert2.subject={:?}", cert2.subject_name());
    // let pkey_cert2 = cert2.public_key().unwrap();

    //let sig_ver = rsa_sig_cert.verify(&PKey::from_rsa(rsa_root_pub).unwrap()).unwrap();
    // let sig_ver = rsa_sig_cert.verify(&pkey_cert2).unwrap();
    // assert! ( sig_ver == true );

    let awkb2 = pem::parse(RSA_SAMPLE_KEY_BLOCK).unwrap();
    let awkb = TR34KeyToken::from_der(&awkb2.contents()).unwrap();
    
    let verify_using_rsa_sig = TR34VerifyOpenssl::new ( |id| {
        println! ( "id={:02X?}", id);
        let cms::signed_data::SignerIdentifier::IssuerAndSerialNumber(isn) = id else{ panic! ( "Unexpected")};
        //println! ( "isn.issuer={:02X?}", isn.issuer.0.get(0).unwrap());
        //let RelativeDistinguishedName(rdn) = isn.issuer.0.get(0).unwrap() else { panic! ( "Unexpected")};02
        println! ( "rdn={:02X?}", isn.issuer.common_name()); //.0.get(0).unwrap().0.get(0).unwrap().value.decode_as::<PrintableString>());
        println! ( "rdn={:02X?}", isn.issuer.country()); //.0.get(1).unwrap().0.get(0).unwrap().value.decode_as::<PrintableString>());
        println! ( "rdn={:02X?}", isn.issuer.organization_unit()); //.0.get(2).unwrap().0.get(0).unwrap().value.decode_as::<PrintableString>());
        
        //assert! ( id == &get_rsa_sig_1_issuer_and_serial());
        //return get_rsa_sig_1_pub_openssl();
        //PKey::from_rsa(rsa_sig_pub.clone()).unwrap()
        //pkey_cert2.clone()
        key_injection_server_public_key.clone()
        //rsa_pub.into()
    });
    assert! ( awkb.verify_signature(verify_using_rsa_sig));

    Ok(())
}



const ECC_SAMPLE_KEY_BLOCK: &str = "MIIEHwYJKoZIhvcNAQcCoIIEEDCCBAwCAQExDzANBglghkgBZQMEAgMFADCCAjYG\
            CSqGSIb3DQEHA6CCAicwggIjAgEDMYIBPKGCATgCAQOggZ6hgZswEAYHKoZIzj0C\
            AQYFK4EEACMDgYYABABmJ2uf6Qhqm4JKJq6AUK/VgczLjXUVECqEm5/zsrMxFWD7\
            XiPq8YpgHqPnqYxHIozS87M5HaA1xBxU78HLVvIfHgFZgDQ72nbXYs5qh1mUy2d4\
            IRJfHMqUOlioKL8aij34zRxFH7Up33xONjQH7WaSK2qftyYrIQcymJodSHyyHY0o\
            lDAVBgYrgQQBCwMwCwYJYIZIAWUDBAEqMHsweTBVMDwxCzAJBgNVBAYTAkJFMQ0w\
            CwYDVQQKEwRuZXhvMR4wHAYDVQQDExVuZXhvIFNDQSBQT0kgRFdOIHRlc3QCFQDy\
            vj9quF3rVsJqeAQ2Mtx9mvjKUwQgVUwnfOB/58hMjFkaHOMD0wJVzVnfSEXY1Zyl\
            fmsxC1Qwgd0GCSqGSIb3DQEHATAdBglghkgBZQMEASoEEKJ7tG0cMG4JQu1GesHt\
            duSAgbDwChEjyzDaqwDPGFqTXks989hjf0IfqRy5f9p+X1bUwtPP5fZsMtlbl4Ht\
            AAYpnfhoiGijabG2Q31Yo9LpwJyp86qALoKPPu4iqPDby7yhSka6GyW4Yl7hb5kA\
            tOKsk20huvFEohUVdbXwMRHkhOaz//PmtKfnGCnFyyW4R4RlgL3EOJuj+9R3FJqB\
            iPZnL8kvHieDQWdieDqS4lQYnBN/gDOLHKBZfV8R5MI/wolhXjGCAbowggG2AgEB\
            MFowQjELMAkGA1UEBhMCQkUxDTALBgNVBAoTBG5leG8xJDAiBgNVBAMTG25leG8t\
            S2V5SW5qZWN0aW9uU2VydmVyLVRNMQIUDWEcnl+OQ2dazfqc2lIYUnqGYtQwDQYJ\
            YIZIAWUDBAIDBQCgga4wGAYJKoZIhvcNAQkDMQsGCSqGSIb3DQEHAzAfBgkqhkiG\
            9w0BBwExEgQQRDAwMTZLMUFEMDBOMDAwMDAgBgoqhkiG9w0BCRkDMRIEEFNnViDT\
            EghQZ9aUMfrWrCEwTwYJKoZIhvcNAQkEMUIEQOnYstuckMlQW7T/ZolP+ZpUnrjB\
            Kuu92Me0uFPM/4dt/9w0lJPxRRcMv5wQGSLn6a5aaqrc3twpvZBsIaIu8eEwCAYG\
            KoZIzj0EBIGKMIGHAkEQg37wMBOiRwQ6eVMvyUbOVWhwJ7kZpgaMfiYtIRSBKp36\
            NHxP2AgmL9d9ajOv/g3NAgj3MXstq080iPhnFXqeqAJCAKdraymNa8ljISC71mg/\
            xZJxmv+i9mKO0GUtoAZzhdrTvWaIi2UoSq83kBa9j0KruB/aHukqJUYs3MJNGZFA\
            fHZr";

#[test]
fn test_ecc_decryption_nexo() {
    
    let priv_key_u = "4054254801738479901853562403503006018363132444973935480756155609729444288428596934864100012430463475006671101545803516444395424250329488194978695722509565146";
    let pub_key_x_u = hex!("007D238487D1745EFA6AC2237548670296DA0B48F3939186E542D2C8B3C246544EBA5B2C6DED2D8F04ED7E55C3C53783B39A01EE1FB061AF2C0BE85F7FD7982AF151");
    let pub_key_y_u = hex!("006289587B63B81A098536763529C743C3270CE2344F0DD6132BCE6DC958F2ABDF64D7B37F9C55B4BC64CC5D31E8BC69A824984E49C85610235E35C49B52C1C27CF6");

    //let ec_key = openssl::ec::EcKey::from_curve_name(openssl::nid::Nid::SECP521R1).unwrap();
    //ec_key.
    let pub_key_u = p521::PublicKey::from_sec1_bytes([[0x4].as_slice(), &pub_key_x_u, &pub_key_y_u].concat().as_slice()).unwrap();
    
    let ec_key_u = p521::Scalar::from_str_vartime(priv_key_u).unwrap();
    let _ec_key_u3 = p521::SecretKey::from_bytes(&ec_key_u.to_bytes()).unwrap();

    assert_eq! ( _ec_key_u3.public_key(), pub_key_u);

    // v is the ephemeral key used in the key agreement, public key is embedded in the CMS structure
    let priv_key_v = "00003E50B1DCCF6A7BF43BD02FA8019753D5B62BDE85DDEDF16ABC28F308EDF153842719C7E2518692A86391204E5CB72B5C34E0FEC8C7C3F85831A2B9D993BCF325";
    let pub_key_x_v = hex!("0066276B9FE9086A9B824A26AE8050AFD581CCCB8D7515102A849B9FF3B2B3311560FB5E23EAF18A601EA3E7A98C47228CD2F3B3391DA035C41C54EFC1CB56F21F1E");
    let pub_key_y_v = hex!("015980343BDA76D762CE6A875994CB677821125F1CCA943A58A828BF1A8A3DF8CD1C451FB529DF7C4E363407ED66922B6A9FB7262B210732989A1D487CB21D8D2894");

    let ec_key_v = p521::Scalar::from_hex_vartime(priv_key_v);
    let _ec_key_v = p521::SecretKey::from_bytes(&ec_key_v.to_bytes()).unwrap();
    let pub_key_v = p521::PublicKey::from_sec1_bytes([[0x4].as_slice(), &pub_key_x_v, &pub_key_y_v].concat().as_slice()).unwrap();

    assert_eq! ( _ec_key_v.public_key(), pub_key_v);

    let awkb = base64::engine::general_purpose::STANDARD.decode(ECC_SAMPLE_KEY_BLOCK).unwrap();
    let awkb = TR34KeyToken::from_der(&awkb).unwrap();

    assert_eq!( awkb.get_random_number().unwrap(), hex!("53675620D312085067D69431FAD6AC21"));
    assert_eq!( awkb.get_key_block_header().unwrap(), b"D0016K1AD00N0000");
    assert_eq!( awkb.get_crl(), None);

    let decrypt_using_krd = TR34DecryptOpenssl::new ( 
        | _id| {
        //assert! ( id == &get_krd_1_issuer_and_serial());
        //return get_krd_1_priv_openssl();

        let group = EcGroup::from_curve_name(openssl::nid::Nid::SECP521R1).unwrap();

        // 2. Convert byte arrays to BigNums


        let x_bn = BigNum::from_slice(&pub_key_x_u).unwrap();
        let y_bn = BigNum::from_slice(&pub_key_y_u).unwrap();
        let d_bn = BigNum::from_slice(&ec_key_u.to_bytes()).unwrap();

        // 3. Create a new point on the P-521 curve
        let mut point = openssl::ec::EcPoint::new(&group).unwrap();
        point.set_affine_coordinates_gfp(&group, &x_bn, &y_bn, &mut openssl::bn::BigNumContext::new().unwrap()).unwrap();
        
    // 4. Create the EcKey from the point
        //let ec_key = EcKey::from_public_key(&group, &point).unwrap();
        let ec_key = EcKey::from_private_components(&group, &d_bn, &point).unwrap();
        PKey::from_ec_key(ec_key).unwrap()

        //Ok(key)

        //PKey::from_ec_key(EcKey::from_public_key_affine_coordinates(openssl::ec::EcGroupRef::, x, y)))
    });
    let plaintext_key_value = awkb.get_plaintext_key2(decrypt_using_krd).unwrap();
    println! ( "key={:02X?}", plaintext_key_value);
    assert_eq!( plaintext_key_value.as_slice(), &hex!("A935FB855161895779C424CBAFBC5C818791CEAA6C0096B44E7FDDDF6A52CE9A"));
    // let decrypt_using_krd = TR34DecryptOpenssl::new ( 
    //     | id| {
    //         println! ( "id={:02X?}", id);
    //     //assert! ( id == &get_krd_1_issuer_and_serial());
    //     //return get_krd_1_priv_openssl();
    //     PKey::from_rsa(rsa_priv.clone()).unwrap()
    //     //rsa_priv.into()
    // });

}

const ECC_NEXO_SCA_MTM_DWN: &str =  "-----BEGIN CERTIFICATE-----\n\
        MIICWzCCAb2gAwIBAgIUMYmhlfa65OkTtOPgFv9A7TSQOlcwCgYIKoZIzj0EAwIw\n\
        NzELMAkGA1UEBhMCQkUxGTAXBgNVBAoMEG5leG8gRUNDIFJDQSBNVE0xDTALBgNV\n\
        BAMMBG5leG8wHhcNMjAwNDIxMTYzMDIwWhcNMjUwNDIwMTYzMDIwWjA7MQswCQYD\n\
        VQQGEwJCRTENMAsGA1UECgwEbmV4bzEdMBsGA1UEAwwUbmV4byBFQ0MgU0NBIE1U\n\
        TSBEV04wgZswEAYHKoZIzj0CAQYFK4EEACMDgYYABAGhpp0RzwI1o+sAHzLjsXPU\n\
        jVmBdOGVuAvl13+OBU3voB8OsxgaInGVTcY1CuIPE3MJ8s0NYJn3HIv2AYwidPnu\n\
        TgH4oRNLjjOj61bEY663pKd/nwrDqbxF5zmN/qQLKag5Etpm7kkjW0RHG4eFJb9M\n\
        s6GnA7B8uWlGcnbu5nrg2hZo0KNgMF4wHQYDVR0OBBYEFDwjhkiCxIt4BHiu1dRz\n\
        Z0anw/xWMB8GA1UdIwQYMBaAFEm/fVoOAZFRzyqGrDJ0dIafskVcMAwGA1UdEwQF\n\
        MAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMCA4GLADCBhwJCAL8Ytkvu\n\
        +E1KfYcPHgz89SzdaOq/Y0YWnhg/8LoCPqWB263WsXYgNG+/eSO4992fI+0FqvVR\n\
        a535S751stxbg7WxAkF/syOjfFT2t48jKmvAM8o82jOa6c4uJP2d7Hht9K75JLNy\n\
        gCiXgrlOJslV886eSExsrbMNIy77DGB9Blj96jqPYQ==\n\
        -----END CERTIFICATE-----"; // Your PEM string

const ECC_NEXO_RCA_MTM_PRIV: &[u8] = &hex!("01C5118DD8BE550A4E0A8CE66A765040099EBFF7BD7C81BAE91C091B2E71C49F070E2D2A1E0B30A432CC0C1BB46F1ACA61559250FB828EB0EAB380A7CB87D4F33979");

// let ecc_nexo_rca_mtm_dwn = "-----BEGIN CERTIFICATE-----\n\
//         MIICWzCCAb2gAwIBAgIUMYmhlfa65OkTtOPgFv9A7TSQOlcwCgYIKoZIzj0EAwIw\n\
//         NzELMAkGA1UEBhMCQkUxGTAXBgNVBAoMEG5leG8gRUNDIFJDQSBNVE0xDTALBgNV\n\
//         BAMMBG5leG8wHhcNMjAwNDIxMTYzMDIwWhcNMjUwNDIwMTYzMDIwWjA7MQswCQYD\n\
//         VQQGEwJCRTENMAsGA1UECgwEbmV4bzEdMBsGA1UEAwwUbmV4byBFQ0MgU0NBIE1U\n\
//         TSBEV04wgZswEAYHKoZIzj0CAQYFK4EEACMDgYYABAGhpp0RzwI1o+sAHzLjsXPU\n\
//         jVmBdOGVuAvl13+OBU3voB8OsxgaInGVTcY1CuIPE3MJ8s0NYJn3HIv2AYwidPnu\n\
//         TgH4oRNLjjOj61bEY663pKd/nwrDqbxF5zmN/qQLKag5Etpm7kkjW0RHG4eFJb9M\n\
//         s6GnA7B8uWlGcnbu5nrg2hZo0KNgMF4wHQYDVR0OBBYEFDwjhkiCxIt4BHiu1dRz\n\
//         Z0anw/xWMB8GA1UdIwQYMBaAFEm/fVoOAZFRzyqGrDJ0dIafskVcMAwGA1UdEwQF\n\
//         MAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMCA4GLADCBhwJCAL8Ytkvu\n\
//         +E1KfYcPHgz89SzdaOq/Y0YWnhg/8LoCPqWB263WsXYgNG+/eSO4992fI+0FqvVR\n\
//         a535S751stxbg7WxAkF/syOjfFT2t48jKmvAM8o82jOa6c4uJP2d7Hht9K75JLNy\n\
//         gCiXgrlOJslV886eSExsrbMNIy77DGB9Blj96jqPYQ==\n\
//         -----END CERTIFICATE-----";

#[test]
#[ignore]
fn test_ecc_verification_nexo() {
    
    let _priv_key_sig = hex!("8AA54FC798C9CD46391DF5229BAAABCA68506F8727849329D4D89F9B36230BCB
            1D1E494B95E3127DD8EA7EA4A860027A405936F7F7454320570A5153AA47F4AB
            70");
    
    

    let ecc_nexo_rca_mtm_dwn2 = hex!("3082025B308201BDA00302010202143189A195F6BAE4E913B4E3E016FF4
        0ED34903A57300A06082A8648CE3D0403023037310B3009060355040613
        02424531193017060355040A0C106E65786F2045434320524341204D544
        D310D300B06035504030C046E65786F301E170D32303034323131363330
        32305A170D3235303432303136333032305A303B310B300906035504061
        3024245310D300B060355040A0C046E65786F311D301B06035504030C14
        6E65786F2045434320534341204D544D2044574E30819B301006072A864
        8CE3D020106052B81040023038186000401A1A69D11CF0235A3EB001F32
        E3B173D48D598174E195B80BE5D77F8E054DEFA01F0EB3181A2271954DC
        6350AE20F137309F2CD0D6099F71C8BF6018C2274F9EE4E01F8A1134B8E
        33A3EB56C463AEB7A4A77F9F0AC3A9BC45E7398DFEA40B29A83912DA66E
        E49235B44471B878525BF4CB3A1A703B07CB969467276EEE67AE0DA1668
        D0A360305E301D0603551D0E041604143C23864882C48B780478AED5D47
        36746A7C3FC56301F0603551D2304183016801449BF7D5A0E019151CF2A
        86AC327474869FB2455C300C0603551D13040530030101FF300E0603551
        D0F0101FF040403020106300A06082A8648CE3D04030203818B00308187
        024200BF18B64BEEF84D4A7D870F1E0CFCF52CDD68EABF6346169E183FF
        0BA023EA581DBADD6B17620346FBF7923B8F7DD9F23ED05AAF5516B9DF9
        4BBE75B2DC5B83B5B102417FB323A37C54F6B78F232A6BC033CA3CDA339
        AE9CE2E24FD9DEC786DF4AEF924B37280289782B94E26C955F3CE9E484C
        6CADB30D232EFB0C607D0658FDEA3A8F61");
    
    let ecc_nexo_rca_mtm_dwn3 = "MIICWzCCAb2gAwIBAgIUMYmhlfa65OkTtOPgFv9A7TSQOlcwCgYIKoZIzj0EAwIwNzELMAkGA1UE\
        BhMCQkUxGTAXBgNVBAoMEG5leG8gRUNDIFJDQSBNVE0xDTALBgNVBAMMBG5leG8wHhcNMjAwNDIxMTYzMD\
        IwWhcNMjUwNDIwMTYzMDIwWjA7MQswCQYDVQQGEwJCRTENMAsGA1UECgwEbmV4bzEdMBsGA1UEAwwUbmV4\
        byBFQ0MgU0NBIE1UTSBEV04wgZswEAYHKoZIzj0CAQYFK4EEACMDgYYABAGhpp0RzwI1o+sAHzLjsXPUjV\
        mBdOGVuAvl13+OBU3voB8OsxgaInGVTcY1CuIPE3MJ8s0NYJn3HIv2AYwidPnuTgH4oRNLjjOj61bEY663\
        pKd/nwrDqbxF5zmN/\
        qQLKag5Etpm7kkjW0RHG4eFJb9Ms6GnA7B8uWlGcnbu5nrg2hZo0KNgMF4wHQYDVR0OBBYEFDwjhkiCxIt\
        4BHiu1dRzZ0anw/xWMB8GA1UdIwQYMBaAFEm/\
        fVoOAZFRzyqGrDJ0dIafskVcMAwGA1UdEwQFMAMBAf8wDgYDVR0PAQH/\
        BAQDAgEGMAoGCCqGSM49BAMCA4GLADCBhwJCAL8Ytkvu+E1KfYcPHgz89SzdaOq/Y0YWnhg/\
        8LoCPqWB263WsXYgNG+/eSO4992fI+0FqvVRa535S751stxbg7WxAkF/\
        syOjfFT2t48jKmvAM8o82jOa6c4uJP2d7Hht9K75JLNygCiXgrlOJslV886eSExsrbMNIy77DGB9Blj96j\
        qPYQ==";

    let root_priv = hex!("01C5118DD8BE550A4E0A8CE66A765040099EBFF7BD7C81BAE91C091B2E71C49F070E2D2A1E0B30A432CC0C1BB46F1ACA61559250FB828EB0EAB380A7CB87D4F33979");
    //let ec_key_sig = p521::Scalar::from_bytes(&priv_key_sig.try_into().unwrap());
    let cert_sign = openssl::x509::X509::from_pem(ECC_NEXO_SCA_MTM_DWN.as_bytes()).unwrap();
    let cert_sign2 = openssl::x509::X509::from_der(&ecc_nexo_rca_mtm_dwn2).unwrap();
    let cert_sign3 = openssl::x509::X509::from_der(&base64::engine::general_purpose::STANDARD.decode(ecc_nexo_rca_mtm_dwn3).unwrap()).unwrap();
    let pub_sign = cert_sign.public_key().unwrap();

    println! ( "cert_sign.issuer={:?}", cert_sign.issuer_name());
    println! ( "cert_sign.subject={:?}", cert_sign.subject_name());
    println! ( "cert_sign3.subject={:?}", cert_sign3.subject_name());
    println! ( "cert_sign2.issuer={:?}", cert_sign2.issuer_name());
    println! ( "cert_sign2.subject={:?}", cert_sign2.subject_name());
    assert_eq! (cert_sign.to_der().unwrap(), cert_sign2.to_der().unwrap());

    let group = openssl::ec::EcGroup::from_curve_name(Nid::SECP521R1).unwrap();
    let root_priv = EcKey::from_private_components(&group, &BigNum::from_slice(&root_priv).unwrap(), &group.generator()).unwrap();
    let root_pub = EcKey::from_public_key(&group, root_priv.public_key()).unwrap();

    let res = cert_sign.verify(&PKey::from_ec_key(root_pub).unwrap()).unwrap();
    println! ( "res={res}");
    // assert!(res == true);

    let awkb2 = base64::engine::general_purpose::STANDARD.decode(ECC_SAMPLE_KEY_BLOCK).unwrap();
    let awkb = TR34KeyToken::from_der(&awkb2).unwrap();

    //let cms = openssl::cms::CmsContentInfo::from_der(&awkb2).unwrap();
   
    let verify_using_ecc_sig = TR34VerifyOpenssl::new ( |id| {
        println! ( "id={:02X?}", id);
        //assert! ( id == &get_rsa_sig_1_issuer_and_serial());
        //return get_rsa_sig_1_pub_openssl();
        //PKey::from_ec_key(rsa_sig_pub.clone()).unwrap()
        let cms::signed_data::SignerIdentifier::IssuerAndSerialNumber(isn) = id else{ panic! ( "Unexpected")};
        //println! ( "isn.issuer={:02X?}", isn.issuer.0.get(0).unwrap());
        //let RelativeDistinguishedName(rdn) = isn.issuer.0.get(0).unwrap() else { panic! ( "Unexpected")};02
        println! ( "rdn={:02X?}", isn.issuer.common_name()); //.0.get(0).unwrap().0.get(0).unwrap().value.decode_as::<PrintableString>());
        println! ( "rdn={:02X?}", isn.issuer.country()); //.0.get(1).unwrap().0.get(0).unwrap().value.decode_as::<PrintableString>());
        println! ( "rdn={:02X?}", isn.issuer.organization_unit()); //0.get(2).unwrap().0.get(0).unwrap().value.decode_as::<PrintableString>());

        pub_sign.clone()
        //rsa_pub.into()
    });
    assert! ( awkb.verify_signature(verify_using_ecc_sig));


}


// Verify certificate chain which seems to be 
// ECC_NEXO_RCA_MTM (no cert available)
//  ECC_NEXO_SCA_MTM_DWN

#[test]
fn test() {
    // 1. Parse Certificate
    let cert = openssl::x509::X509::from_pem(ECC_NEXO_SCA_MTM_DWN.as_bytes()).unwrap();
    //assert_eq!(cert.to_der().unwrap(), &cert_der);

    println! ( "cert_issuer={:?}", cert.issuer_name());
    println! ( "cert_name={:?}", cert.subject_name());
    // 2. Setup Group
    let group = openssl::ec::EcGroup::from_curve_name(Nid::SECP521R1).unwrap();

    // 3. Create Private Key
    let priv_bn = BigNum::from_slice(&ECC_NEXO_RCA_MTM_PRIV).unwrap();
    
    // We pass &group.generator() as the point; OpenSSL calculates the actual public point 
    // from the private scalar for us.
    let ec_key = EcKey::from_private_components(&group, &priv_bn, &group.generator()).unwrap();

    // 4. Wrap as PKey
    // We wrap it directly. Even though it's a "Private" PKey, 
    // it functions as a Public Key for verification purposes.
    let signer_pkey = PKey::from_ec_key(ec_key).unwrap();

    // 5. Verify
    // res will be true if the signature is valid
    let res = cert.verify(&signer_pkey).unwrap();
    
    println!("Signature valid: {res}");
}



// From Nexo Card Spec v4, 7.1.4.1
#[test]
fn test_tr_31_1 () {

    let encrypted_key_block = "B0080D0TE00N0000A94925D997930349D20AC87AEA9D5A282EB732BA1F9378E10104F976B3D7925E";
    let kbpk = hex!("37233E89 0B0104E9 BC943D0E 45EAE5A7");

    let mut key_block_factory =  keyblock::KeyBlockBTdes2::new ( &kbpk.into()); 
    let result = key_block_factory.unwrap(encrypted_key_block).unwrap();

    assert_eq! ( result.get_secret(), hex!("A7 5D 20 F7 04 51 75 45 3E 29 25 9D 3B 08 A7 2A"));
}

// From Nexo Card Spec v4, 7.1.4.2
#[test]
fn test_tr_31_2 () {

    let encrypted_key_block = "B0104B0TX00N0100KS18123456789012345678900C69FE2707F5D719FC8DB16722FEDF8B2721E1C8F1D6268EBBCB521BC7FB4A3D";
    let kbpk = hex!("37233E89 0B0104E9 BC943D0E 45EAE5A7");

    let mut key_block_factory =  keyblock::KeyBlockBTdes2::new ( &kbpk.into()); 
    let result = key_block_factory.unwrap(encrypted_key_block).unwrap();

    assert_eq! ( result.get_secret(), hex!("EE 3A E6 44 1C 2E EE 18 3F 3B 41 79 2D BC D3 18"));
    assert_eq! ( result.get_optional_block_by_id(&OptionalKeyBlockId::KS_KEY_SERIAL).unwrap(), "12345678901234567890");
}


// From Nexo Card Spec v4, 7.1.4.3
#[test]
fn test_tr_31_3 () {

    let encrypted_key_block = "D0144P0AE01N00005CE0B527BEA69832303EB4144DF91A900639291E06F74BA0BAD1D90DD27A60F1BF3C4F4E1A327EE7398C49A916E7A9B1A7C51D3D85200E686327946E4064AE95";
    let kbpk = hex!("02020202 CDEF0123 CDEF0123 02020202");

    let mut key_block_factory =  keyblock::KeyBlockDAes128::new ( &kbpk.into()); 
    let result = key_block_factory.unwrap(encrypted_key_block).unwrap();

    assert_eq! ( result.get_secret(), hex!("31485CB8 19D3955F 98454B7E FFA23CCD"));
}


// From Nexo Card Spec v4, 7.1.4.4
#[test]
fn test_tr_31_4 () {

    let encrypted_key_block = "D0192B0AX00N0200KS1812345678901234567890PB18B0DE930E3A59E3AE3C3439635BDC5D8F32A336FD9B871B4EEB9870B67C725AEC7ACF7DC1914D6BE8C96EF653A16A62F63D79E09D29AC695621B86AC3CF29396AD0DB376C914EC06730AC";
    let kbpk = hex!("02020202CDEF0123CDEF012302020202");


    let mut key_block_factory =  keyblock::KeyBlockDAes128::new ( &kbpk.into()); 
    let result = key_block_factory.unwrap(encrypted_key_block).unwrap();

    assert_eq! ( result.get_secret(), hex!("31485CB8 19D3955F 98454B7E FFA23CCD"));
    assert_eq! ( result.get_optional_block_by_id(&OptionalKeyBlockId::KS_KEY_SERIAL).unwrap(), "12345678901234567890");  // Incorrect in the table as 0000000

}

// From Nexo Card Spec v4, 7.1.4.6
#[test]
fn test_tr_31_6 () {

    let encrypted_key_block = "D0192B1AX00N0200IK141234567890ABCDEFPB1CD9379D98C9E7FDAEBF43E2577B54B8005CC5EB8841371DE2AD276A5C626E0092F48EFBF100C2528A0A1202535C3D80EA6D39B28E60C44476B2FB3F328C3F83FD83A1170BA76B228061552578";
    let kbpk = hex!("85EA58D6 0C10A0E2 80CB213B 47057F90");

    let mut key_block_factory =  keyblock::KeyBlockDAes128::new ( &kbpk.into()); 
    let result = key_block_factory.unwrap(encrypted_key_block).unwrap();

    assert_eq! ( result.get_secret(), hex!("67B3429B 2275455E BE8359DD 4CFD48A8"));
    assert_eq! ( result.get_optional_block_by_id(&OptionalKeyBlockId::IK_INITIAL_KEY_ID).unwrap(), "1234567890ABCDEF");  // Incorrect in the table as 0000000
    
}

// From Nexo Card Spec v4, 7.1.4.7
// Believe there is a mistake in derivation of the encryption key which is compensated for by a hack in the new function in the KeyBlockCrypto2 struct
#[test]
fn test_tr_31_7 () {

    let encrypted_key_block = "D0192B1AX00N0200IK141234567890ABCDEFPB1C1C89F902D2A3E8915602C31141DD699D5B9E6FC24C5437CA8B21798FF391A4128D4AE1EA2DF9697C297DD43249230A020B9DB745A826917346B61297C1603775C29AA4770CF3221943345596";
    let kbpk = hex!("05E8D9FE 09D1532A EAFB3C66 2455799C D4D01C78 29715A31");

    let mut key_block_factory =  keyblock::KeyBlockDAes192::new ( &kbpk.into()); 
    let result = key_block_factory.unwrap(encrypted_key_block).unwrap();

    assert_eq! ( result.get_secret(), hex!("419628CE 74CF3701 BEE67A84 B0EBF4FC 526E1777 DC5AEF78"));
    assert_eq! ( result.get_optional_block_by_id(&OptionalKeyBlockId::IK_INITIAL_KEY_ID).unwrap(), "1234567890ABCDEF");  // Incorrect in the table as 0000000
    
}

// From Nexo Card Spec v4, 7.1.4.8
#[test]
fn test_tr_31_8 () {

    let encrypted_key_block = "D0192B1AX00N0200IK141234567890ABCDEFPB1C765B0C0C4D609624BE3E206E671E1F047C307D637B25BF6BD770481CDC4BB8B449116748A6364B61D9905E55C45668260157B9EACD1F1B1D9535C451928090613A0103CC764333E2FCED8DB6";
    let kbpk = hex!("04D0F4D5 8D86D03D 4A76728B DAC349B3 6146FCC8 6D6909D6 D7835E8A 8F9CCD1F");

    let mut key_block_factory =  keyblock::KeyBlockDAes256::new ( &kbpk.into()); 
    let result = key_block_factory.unwrap(encrypted_key_block).unwrap();

    assert_eq! ( result.get_secret(), hex!("460706B8 CB5C82D2 69A97B64 6B92C9B2 B31D9182 FC3E2290 BB4E53F7 5C436FFC"));
    assert_eq! ( result.get_optional_block_by_id(&OptionalKeyBlockId::IK_INITIAL_KEY_ID).unwrap(), "1234567890ABCDEF");  // Incorrect in the table as 0000000
    
}