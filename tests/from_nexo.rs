use aead::KeyInit;
use hex_literal::hex;
use keyblock::OptionalKeyBlockId;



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