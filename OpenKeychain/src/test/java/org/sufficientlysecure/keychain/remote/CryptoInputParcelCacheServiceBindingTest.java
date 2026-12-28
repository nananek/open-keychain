package org.sufficientlysecure.keychain.remote;

import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

import android.content.Intent;
import android.os.Handler;
import android.os.Looper;
import android.os.Message;
import android.os.Messenger;

import androidx.annotation.Nullable;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.Robolectric;
import org.sufficientlysecure.keychain.KeychainTestRunner;
import org.sufficientlysecure.keychain.remote.CryptoInputParcelCacheService.Binding;
import org.sufficientlysecure.keychain.service.input.CryptoInputParcel;
import org.sufficientlysecure.keychain.util.Passphrase;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.robolectric.Shadows.shadowOf;

@RunWith(KeychainTestRunner.class)
public class CryptoInputParcelCacheServiceBindingTest {
    private CryptoInputParcelCacheService service;

    @Before
    public void setUp() {
        service = Robolectric.buildService(CryptoInputParcelCacheService.class).create().get();
    }

    @Test
    public void bindingMatchesWhenAllFieldsAreEqual() {
        Binding first = new Binding("com.example.app", 1001, "action.sign", new long[] { 1L, 2L }, false);
        Binding second = new Binding("com.example.app", 1001, "action.sign", new long[] { 2L, 1L }, false);

        assertTrue(Binding.matches(first, second));
    }

    @Test
    public void bindingRejectsMismatchedFields() {
        Binding expected = new Binding("com.example.app", 1001, "action.sign", new long[] { 1L, 2L }, false);

        assertFalse(Binding.matches(expected,
                new Binding("com.example.other", 1001, "action.sign", new long[] { 1L, 2L }, false)));
        assertFalse(Binding.matches(expected,
                new Binding("com.example.app", 1002, "action.sign", new long[] { 1L, 2L }, false)));
        assertFalse(Binding.matches(expected,
                new Binding("com.example.app", 1001, "action.verify", new long[] { 1L, 2L }, false)));
        assertFalse(Binding.matches(expected,
                new Binding("com.example.app", 1001, "action.sign", new long[] { 1L, 3L }, false)));
        assertFalse(Binding.matches(expected,
                new Binding("com.example.app", 1001, "action.sign", new long[] { 1L }, false)));
        assertFalse(Binding.matches(expected,
                new Binding("com.example.app", 1001, "action.sign", null, false)));
        assertFalse(Binding.matches(expected,
                new Binding("com.example.app", 1001, "action.sign", new long[] { 1L, 2L }, true)));
    }

    @Test
    public void bindingRejectsMissingBinding() {
        Binding expected = new Binding("com.example.app", 1001, "action.sign", new long[] { 1L }, false);

        assertFalse(Binding.matches(expected, null));
        assertFalse(Binding.matches(null, expected));
        assertTrue(Binding.matches((Binding) null, null));
        assertTrue(Binding.matches(new Binding("pkg", 1, "a", null, false),
                new Binding("pkg", 1, "a", null, false)));
    }

    @Test
    public void bindingRoundTripsThroughIntentExtras() {
        Binding original = new Binding("com.example.app", 1001, "action.decrypt", new long[] { 7L, 3L }, false);
        Intent intent = new Intent();
        original.writeToIntent(intent);

        Binding restored = Binding.readFromIntent(intent);

        assertNotNull(restored);
        assertTrue(Binding.matches(original, restored));
        assertTrue(Binding.matches(restored,
                new Binding("com.example.app", 1001, "action.decrypt", new long[] { 3L, 7L }, false)));
    }

    @Test
    public void bindingIsAbsentWithoutExtras() {
        assertNull(Binding.readFromIntent(new Intent()));
    }

    @Test
    public void serviceReturnsParcelWhenBindingMatches() {
        CryptoInputParcel inputParcel = CryptoInputParcel.createCryptoInputParcel(new Passphrase("secret"));
        Binding binding = new Binding("com.example.app", 1001, "action.sign", new long[] { 1L }, false);
        UUID uuid = addEntry(inputParcel, binding);

        Message reply = getEntry(uuid, binding);

        assertNotNull(reply);
        assertEquals(1, reply.what);
        CryptoInputParcel received = reply.getData().getParcelable(
                CryptoInputParcelCacheService.EXTRA_CRYPTO_INPUT_PARCEL);
        assertNotNull(received);
        assertEquals(new Passphrase("secret"), received.getPassphrase());
    }

    @Test
    public void serviceRejectsParcelWhenBindingMismatches() {
        CryptoInputParcel inputParcel = CryptoInputParcel.createCryptoInputParcel(new Passphrase("secret"));
        Binding addedBinding = new Binding("com.example.app", 1001, "action.sign", new long[] { 1L }, false);
        UUID uuid = addEntry(inputParcel, addedBinding);

        Binding requestedBinding = new Binding("com.example.app", 1001, "action.sign", new long[] { 2L }, false);
        Message reply = getEntry(uuid, requestedBinding);

        assertNotNull(reply);
        assertEquals(2, reply.what);
    }

    @Test
    public void serviceRejectsLegacyEntryWithoutBindingForBoundRequest() {
        CryptoInputParcel inputParcel = CryptoInputParcel.createCryptoInputParcel(new Passphrase("secret"));
        UUID uuid = addEntry(inputParcel, null);

        Binding requestedBinding = new Binding("com.example.app", 1001, "action.sign", new long[] { 1L }, false);
        Message reply = getEntry(uuid, requestedBinding);

        assertNotNull(reply);
        assertEquals(2, reply.what);
    }

    @Test
    public void serviceStillMatchesUnboundEntryForUnboundRequest() {
        CryptoInputParcel inputParcel = CryptoInputParcel.createCryptoInputParcel(new Passphrase("secret"));
        UUID uuid = addEntry(inputParcel, null);

        Message reply = getEntry(uuid, null);

        assertNotNull(reply);
        assertEquals(1, reply.what);
    }

    private UUID addEntry(CryptoInputParcel inputParcel, @Nullable Binding binding) {
        UUID uuid = UUID.randomUUID();
        Intent intent = new Intent();
        intent.setAction(CryptoInputParcelCacheService.ACTION_ADD);
        intent.putExtra(CryptoInputParcelCacheService.EXTRA_UUID1, uuid.getMostSignificantBits());
        intent.putExtra(CryptoInputParcelCacheService.EXTRA_UUID2, uuid.getLeastSignificantBits());
        intent.putExtra(CryptoInputParcelCacheService.EXTRA_CRYPTO_INPUT_PARCEL, inputParcel);
        if (binding != null) {
            binding.writeToIntent(intent);
        }
        service.onStartCommand(intent, 0, 0);
        return uuid;
    }

    private Message getEntry(UUID uuid, @Nullable Binding binding) {
        final AtomicReference<Message> reply = new AtomicReference<>();
        Handler handler = new Handler(Looper.getMainLooper(), new Handler.Callback() {
            @Override
            public boolean handleMessage(Message msg) {
                reply.set(Message.obtain(msg));
                return true;
            }
        });
        Intent intent = new Intent();
        intent.setAction(CryptoInputParcelCacheService.ACTION_GET);
        intent.putExtra(CryptoInputParcelCacheService.EXTRA_UUID1, uuid.getMostSignificantBits());
        intent.putExtra(CryptoInputParcelCacheService.EXTRA_UUID2, uuid.getLeastSignificantBits());
        intent.putExtra(CryptoInputParcelCacheService.EXTRA_MESSENGER, new Messenger(handler));
        if (binding != null) {
            binding.writeToIntent(intent);
        }
        service.onStartCommand(intent, 0, 0);
        shadowOf(Looper.getMainLooper()).idle();
        return reply.get();
    }
}
