package org.sufficientlysecure.keychain.securitytoken.usb.tpdu;

import org.bouncycastle.util.encoders.Hex;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.sufficientlysecure.keychain.KeychainTestRunner;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

@RunWith(KeychainTestRunner.class)
public class BlockToStringTest {

    @Test
    public void toStringDoesNotContainPayloadHex() throws Exception {
        byte[] apdu = Hex.decode("00 20 00 82 06 31 32 33 34 35 36");
        IBlock block = new IBlock(BlockChecksumAlgorithm.LRC, (byte) 0, (byte) 1, false,
                apdu, 0, apdu.length);

        String blockString = block.toString();

        assertFalse(blockString.contains(Hex.toHexString(apdu)));
        assertTrue(blockString.startsWith("IBlock"));
        assertTrue(blockString.contains("len=" + apdu.length));
    }
}
