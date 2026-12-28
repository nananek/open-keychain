package org.sufficientlysecure.keychain.remote;

import java.util.Date;

import android.app.PendingIntent;
import android.content.Intent;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.openintents.openpgp.util.OpenPgpApi;
import org.robolectric.RuntimeEnvironment;
import org.sufficientlysecure.keychain.KeychainTestRunner;
import org.sufficientlysecure.keychain.remote.CryptoInputParcelCacheService.Binding;
import org.sufficientlysecure.keychain.remote.ui.RemotePassphraseDialogActivity;
import org.sufficientlysecure.keychain.remote.ui.RemoteSecurityTokenOperationActivity;
import org.sufficientlysecure.keychain.service.input.CryptoInputParcel;
import org.sufficientlysecure.keychain.service.input.RequiredInputParcel;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.robolectric.Shadows.shadowOf;

@RunWith(KeychainTestRunner.class)
public class ApiPendingIntentFactoryTest {
    private ApiPendingIntentFactory factory;

    @Before
    public void setUp() {
        factory = new ApiPendingIntentFactory(RuntimeEnvironment.getApplication());
    }

    @Test
    public void requiredInputPiWritesBindingToPassphraseActivityIntent() {
        Intent data = new Intent(OpenPgpApi.ACTION_SIGN);
        RequiredInputParcel requiredInput = RequiredInputParcel.createRequiredSignPassphrase(
                0x1234L, 0x5678L, new Date());

        PendingIntent pendingIntent = factory.requiredInputPi(data, requiredInput,
                CryptoInputParcel.createCryptoInputParcel(), "com.example.app", 1001,
                OpenPgpApi.ACTION_SIGN, new long[] { 0x1234L });

        Intent savedIntent = shadowOf(pendingIntent).getSavedIntent();
        assertEquals(RemotePassphraseDialogActivity.class.getName(), savedIntent.getComponent().getClassName());
        Binding binding = Binding.readFromIntent(savedIntent);
        assertNotNull(binding);
        assertTrue(Binding.matches(new Binding("com.example.app", 1001,
                OpenPgpApi.ACTION_SIGN, new long[] { 0x1234L }, false), binding));
    }

    @Test
    public void requiredInputPiWritesBindingToSecurityTokenActivityIntent() {
        Intent data = new Intent(OpenPgpApi.ACTION_DECRYPT_VERIFY);
        RequiredInputParcel requiredInput = RequiredInputParcel.createSecurityTokenDecryptOperation(
                0x1234L, 0x5678L, new byte[] { 1, 2, 3 });

        PendingIntent pendingIntent = factory.requiredInputPi(data, requiredInput,
                CryptoInputParcel.createCryptoInputParcel(), "com.example.app", 1001,
                OpenPgpApi.ACTION_DECRYPT_VERIFY, new long[] { 0x1234L, 0x9abcL });

        Intent savedIntent = shadowOf(pendingIntent).getSavedIntent();
        assertEquals(RemoteSecurityTokenOperationActivity.class.getName(),
                savedIntent.getComponent().getClassName());
        Binding binding = Binding.readFromIntent(savedIntent);
        assertNotNull(binding);
        assertTrue(Binding.matches(new Binding("com.example.app", 1001,
                OpenPgpApi.ACTION_DECRYPT_VERIFY, new long[] { 0x9abcL, 0x1234L }, false), binding));
    }
}
