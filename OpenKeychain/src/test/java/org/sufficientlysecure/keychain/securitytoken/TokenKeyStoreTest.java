package org.sufficientlysecure.keychain.securitytoken;

import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.Set;

import android.content.Context;

import org.bouncycastle.util.encoders.Hex;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RuntimeEnvironment;
import org.sufficientlysecure.keychain.KeychainTestRunner;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

@RunWith(KeychainTestRunner.class)
public class TokenKeyStoreTest {
    private static final byte[] AID_A = Hex.decode("D2760001240100000006368707980000");
    private static final byte[] AID_B = Hex.decode("D2760001240100000006368703380000");

    private Context context;
    private TokenKeyStore store;

    @Before
    public void setUp() {
        context = RuntimeEnvironment.getApplication();
        store = new TokenKeyStore(context);
        store.clear();
    }

    @Test
    public void recordTokenKeysStoresAllSubkeyIdsAndSurvivesNewInstance() {
        long signKeyId = 0x1111111111111111L;
        long encryptKeyId = 0x2222222222222222L;
        long authKeyId = 0x3333333333333333L;
        OpenPgpCapabilities capabilities = mock(OpenPgpCapabilities.class);
        when(capabilities.getAid()).thenReturn(AID_A);
        when(capabilities.getFingerprintSign()).thenReturn(fingerprintWithKeyId(signKeyId));
        when(capabilities.getFingerprintEncrypt()).thenReturn(fingerprintWithKeyId(encryptKeyId));
        when(capabilities.getFingerprintAuth()).thenReturn(fingerprintWithKeyId(authKeyId));

        store.recordTokenCapabilities(capabilities);

        TokenKeyStore reloaded = new TokenKeyStore(context);
        assertEquals("36870798", reloaded.getSerialForSubKeyId(signKeyId));
        assertEquals("36870798", reloaded.getSerialForSubKeyId(encryptKeyId));
        assertEquals("36870798", reloaded.getSerialForSubKeyId(authKeyId));
        assertNull(reloaded.getSerialForSubKeyId(0x4444444444444444L));

        Set<Long> subKeyIds = reloaded.getSubKeyIdsForSerial("36870798");
        assertTrue(subKeyIds.containsAll(Arrays.asList(signKeyId, encryptKeyId, authKeyId)));
    }

    @Test
    public void recordTokenKeysKeepsMultipleTokensSeparate() {
        long authKeyA = 0xAAAAAAAAAAAAAAAAL;
        long authKeyB = 0xBBBBBBBBBBBBBBBBL;
        store.recordTokenKeys(AID_A, null, null, fingerprintWithKeyId(authKeyA));
        store.recordTokenKeys(AID_B, null, null, fingerprintWithKeyId(authKeyB));

        assertEquals("36870798", store.getSerialForSubKeyId(authKeyA));
        assertEquals("36870338", store.getSerialForSubKeyId(authKeyB));
    }

    @Test
    public void recordTokenKeysIgnoresEmptyAndUnknownSlots() {
        long authKeyId = 0x1234567890ABCDEFL;
        store.recordTokenKeys(AID_A, null, new byte[0], fingerprintWithKeyId(authKeyId));
        store.recordTokenKeys(Hex.decode("D2760001240100000006000000000000"),
                fingerprintWithKeyId(0x5555555555555555L), null, null);

        assertEquals("36870798", store.getSerialForSubKeyId(authKeyId));
        assertNull(store.getSerialForSubKeyId(0L));
        assertNull(store.getSerialForSubKeyId(0x5555555555555555L));
        assertTrue(store.getSubKeyIdsForSerial("00000000").isEmpty());
    }

    @Test
    public void recordMappingAndClear() {
        long authKeyId = 0x1234567890ABCDEFL;
        store.recordMapping("36870798", authKeyId);

        assertEquals("36870798", store.getSerialForSubKeyId(authKeyId));
        assertTrue(store.getSubKeyIdsForSerial("36870798").contains(authKeyId));

        store.clear();
        assertNull(store.getSerialForSubKeyId(authKeyId));
        assertTrue(store.getSubKeyIdsForSerial("36870798").isEmpty());
    }

    private static byte[] fingerprintWithKeyId(long keyId) {
        byte[] fingerprint = new byte[20];
        Arrays.fill(fingerprint, 0, 12, (byte) 0x42);
        ByteBuffer.wrap(fingerprint, 12, 8).putLong(keyId);
        return fingerprint;
    }
}
