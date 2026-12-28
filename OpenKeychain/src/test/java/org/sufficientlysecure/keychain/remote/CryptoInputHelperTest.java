package org.sufficientlysecure.keychain.remote;

import java.nio.ByteBuffer;

import android.content.Context;
import android.content.Intent;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.openintents.openpgp.OpenPgpDecryptionResult;
import org.openintents.openpgp.util.OpenPgpApi;
import org.sufficientlysecure.keychain.KeychainTestRunner;
import org.sufficientlysecure.keychain.service.input.CryptoInputParcel;
import org.sufficientlysecure.keychain.util.Passphrase;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.mockito.Mockito.mock;

@RunWith(KeychainTestRunner.class)
public class CryptoInputHelperTest {
    @Test
    public void getCryptoInputParcelUsesFreshSignatureTimeForSignAndEncrypt() {
        CryptoInputParcel parcel =
                CryptoInputHelper.getCryptoInputParcel(mock(Context.class), new Intent(), true);

        assertNotNull(parcel.getSignatureTime());
        assertNull(parcel.getPassphrase());
        assertTrue(parcel.getCryptoData().isEmpty());
    }

    @Test
    public void getCryptoInputParcelOmitsSignatureTimeForDecrypt() {
        CryptoInputParcel parcel =
                CryptoInputHelper.getCryptoInputParcel(mock(Context.class), new Intent(), false);

        assertNull(parcel.getSignatureTime());
        assertNull(parcel.getPassphrase());
        assertTrue(parcel.getCryptoData().isEmpty());
    }

    @Test
    public void apiCallAppliesPassphraseOverride() {
        Intent data = new Intent();
        data.putExtra(OpenPgpApi.EXTRA_PASSPHRASE, "secret".toCharArray());

        CryptoInputParcel parcel =
                CryptoInputHelper.getCryptoInputParcelForApiCall(mock(Context.class), data, true);

        assertEquals(new Passphrase("secret"), parcel.getPassphrase());
        assertNull(parcel.getPassphraseSubkey());
        assertNotNull(parcel.getSignatureTime());
    }

    @Test
    public void apiCallWithoutPassphraseExtraKeepsPassphraseEmpty() {
        CryptoInputParcel parcel =
                CryptoInputHelper.getCryptoInputParcelForApiCall(mock(Context.class), new Intent(), false);

        assertNull(parcel.getPassphrase());
        assertNull(parcel.getSignatureTime());
    }

    @Test
    public void applyDecryptionResultAddsSessionKeyToCryptoData() {
        byte[] sessionKey = new byte[] { 1, 2, 3 };
        byte[] decryptedSessionKey = new byte[] { 4, 5, 6 };
        Intent data = new Intent();
        data.putExtra(OpenPgpApi.EXTRA_DECRYPTION_RESULT,
                new OpenPgpDecryptionResult(
                        OpenPgpDecryptionResult.RESULT_ENCRYPTED, sessionKey, decryptedSessionKey));

        CryptoInputParcel parcel = CryptoInputHelper.applyDecryptionResult(
                data, CryptoInputParcel.createCryptoInputParcel());

        assertArrayEquals(decryptedSessionKey,
                parcel.getCryptoData().get(ByteBuffer.wrap(sessionKey)));
    }

    @Test
    public void applyDecryptionResultWithoutSessionKeyLeavesParcelUnchanged() {
        Intent data = new Intent();
        data.putExtra(OpenPgpApi.EXTRA_DECRYPTION_RESULT,
                new OpenPgpDecryptionResult(OpenPgpDecryptionResult.RESULT_NOT_ENCRYPTED));

        CryptoInputParcel parcel = CryptoInputHelper.applyDecryptionResult(
                data, CryptoInputParcel.createCryptoInputParcel());

        assertTrue(parcel.getCryptoData().isEmpty());
        assertNull(parcel.getSignatureTime());
    }
}
