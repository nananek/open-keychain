package org.sufficientlysecure.keychain.securitytoken;

import org.bouncycastle.util.encoders.Hex;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.sufficientlysecure.keychain.KeychainTestRunner;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

@RunWith(KeychainTestRunner.class)
public class TokenAidSerialTest {
    @Test
    public void fromAidParsesYubiKeySerial36870798() {
        byte[] aid = Hex.decode("D2760001240100000006368707980000");

        assertEquals("36870798", TokenAidSerial.fromAid(aid));
    }

    @Test
    public void fromAidParsesYubiKeySerial36870338() {
        byte[] aid = Hex.decode("D2760001240100000006368703380000");

        assertEquals("36870338", TokenAidSerial.fromAid(aid));
    }

    @Test
    public void fromAidReturnsNullForInvalidOrUnknownAid() {
        assertNull(TokenAidSerial.fromAid(null));
        assertNull(TokenAidSerial.fromAid(new byte[15]));
        assertNull(TokenAidSerial.fromAid(Hex.decode("D2760001240100000006000000000000")));
    }
}
