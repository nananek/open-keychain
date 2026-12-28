package org.sufficientlysecure.keychain.securitytoken;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.Arrays;

import org.bouncycastle.util.encoders.Hex;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.sufficientlysecure.keychain.KeychainTestRunner;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

@RunWith(KeychainTestRunner.class)
public class OpenPgpCapabilitiesTest {
    private static final byte[] AID = Hex.decode("d2760001240102000000000000010000");
    private static final byte[] HISTORICAL_BYTES = Hex.decode("007300008000000000000000000000");
    private static final byte[] EXTENDED_CAPS = Hex.decode("a5020000000000200100");
    private static final byte[] RSA_2048 = Hex.decode("010800001103");
    private static final byte[] RSA_3072 = Hex.decode("010c00001103");
    private static final byte[] PW_STATUS = Hex.decode("007f7f7f030303");

    @Test
    public void parsesCommonTlvsFromTopLevelAndIgnoresUnknown() throws Exception {
        byte[] fingerprintData = fingerprintData();
        byte[] data = concat(
                tlv(0x4F, AID),
                tlv(0x5F52, HISTORICAL_BYTES),
                tlv(0xC0, EXTENDED_CAPS),
                tlv(0xC1, RSA_2048),
                tlv(0xC2, RSA_2048),
                tlv(0xC3, RSA_2048),
                tlv(0xC4, PW_STATUS),
                tlv(0xC5, fingerprintData),
                tlv(0xCA, new byte[] { 1, 2 }));

        OpenPgpCapabilities caps = OpenPgpCapabilities.fromBytes(data);

        assertArrayEquals(AID, caps.getAid());
        assertArrayEquals(HISTORICAL_BYTES, caps.getHistoricalBytes());
        assertExtendedCaps(caps);
        assertKeyFormats(caps, 2048);
        assertArrayEquals(PW_STATUS, caps.getPwStatusBytes());
        assertFingerprints(caps, fingerprintData);
    }

    @Test
    public void parsesCommonTlvsInsideDdoInOrderAndIgnoresUnknown() throws Exception {
        byte[] fingerprintData = fingerprintData();
        byte[] ddo = tlv(0x73, concat(
                tlv(0xC0, EXTENDED_CAPS),
                tlv(0xC1, RSA_2048),
                tlv(0xC1, RSA_3072),
                tlv(0xC2, RSA_2048),
                tlv(0xC3, RSA_2048),
                tlv(0xC4, PW_STATUS),
                tlv(0xC5, fingerprintData),
                tlv(0xCA, new byte[] { 1, 2 })));

        OpenPgpCapabilities caps = OpenPgpCapabilities.fromBytes(concat(
                tlv(0x4F, AID), tlv(0x5F52, HISTORICAL_BYTES), ddo));

        assertArrayEquals(AID, caps.getAid());
        assertArrayEquals(HISTORICAL_BYTES, caps.getHistoricalBytes());
        assertExtendedCaps(caps);
        assertEquals(3072, ((RsaKeyFormat) caps.getSignKeyFormat()).modulusLength());
        assertArrayEquals(PW_STATUS, caps.getPwStatusBytes());
        assertFingerprints(caps, fingerprintData);
    }

    @Test(expected = IllegalArgumentException.class)
    public void malformedKeyFormatInDdoStillThrows() throws IOException {
        byte[] ddo = tlv(0x73, tlv(0xC1, new byte[] { 0x7f, 0x00 }));

        OpenPgpCapabilities.fromBytes(ddo);
    }

    private static void assertExtendedCaps(OpenPgpCapabilities caps) {
        assertTrue(caps.isHasSM());
        assertTrue(caps.isHasAesSm());
        assertFalse(caps.isHasScp11bSm());
        assertTrue(caps.isHasKeyImport());
        assertTrue(caps.isAttributesChangable());
        assertTrue(caps.isHasKdf());
        assertEquals(Integer.valueOf(32), caps.getMaxCmdLen());
        assertEquals(Integer.valueOf(256), caps.getMaxRspLen());
    }

    private static void assertKeyFormats(OpenPgpCapabilities caps, int modulusLength) {
        assertEquals(modulusLength, ((RsaKeyFormat) caps.getSignKeyFormat()).modulusLength());
        assertEquals(modulusLength, ((RsaKeyFormat) caps.getEncryptKeyFormat()).modulusLength());
        assertEquals(modulusLength, ((RsaKeyFormat) caps.getAuthKeyFormat()).modulusLength());
    }

    private static void assertFingerprints(OpenPgpCapabilities caps, byte[] fingerprintData) {
        assertArrayEquals(Arrays.copyOfRange(fingerprintData, 0, 20), caps.getFingerprintSign());
        assertArrayEquals(Arrays.copyOfRange(fingerprintData, 20, 40), caps.getFingerprintEncrypt());
        assertArrayEquals(Arrays.copyOfRange(fingerprintData, 40, 60), caps.getFingerprintAuth());
    }

    private static byte[] fingerprintData() {
        byte[] fingerprints = new byte[60];
        Arrays.fill(fingerprints, 0, 20, (byte) 0x11);
        Arrays.fill(fingerprints, 20, 40, (byte) 0x22);
        Arrays.fill(fingerprints, 40, 60, (byte) 0x33);
        return fingerprints;
    }

    private static byte[] tlv(int tag, byte[] value) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        if (tag > 0xFF) {
            out.write((tag >> 8) & 0xFF);
            out.write(tag & 0xFF);
        } else {
            out.write(tag);
        }
        if (value.length < 0x80) {
            out.write(value.length);
        } else if (value.length <= 0xFF) {
            out.write(0x81);
            out.write(value.length);
        } else {
            out.write(0x82);
            out.write((value.length >> 8) & 0xFF);
            out.write(value.length & 0xFF);
        }
        out.write(value, 0, value.length);
        return out.toByteArray();
    }

    private static byte[] concat(byte[]... arrays) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] array : arrays) {
            out.write(array, 0, array.length);
        }
        return out.toByteArray();
    }
}
