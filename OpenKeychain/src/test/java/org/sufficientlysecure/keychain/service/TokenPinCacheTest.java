package org.sufficientlysecure.keychain.service;

import android.os.Parcel;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.sufficientlysecure.keychain.KeychainTestRunner;
import org.sufficientlysecure.keychain.util.Passphrase;

@RunWith(KeychainTestRunner.class)
public class TokenPinCacheTest {
    private static final byte[] AID_A = new byte[] { 1, 2, 3, 4 };
    private static final byte[] AID_B = new byte[] { 1, 2, 3, 5 };

    @Test
    public void entriesAreKeyedByFullTokenAid() {
        TokenPinCache cache = new TokenPinCache();
        Passphrase pinA = new Passphrase("111111");
        Passphrase pinB = new Passphrase("222222");

        cache.put(AID_A, pinA, "card A");
        cache.put(AID_B, pinB, "card B");

        Assert.assertEquals(2, cache.size());
        Assert.assertEquals("card A", cache.get(AID_A).getLabel());
        Assert.assertEquals("card B", cache.get(AID_B).getLabel());
        Assert.assertEquals(pinA, cache.get(AID_A).getPassphrase());
        Assert.assertEquals(pinB, cache.get(AID_B).getPassphrase());
        Assert.assertNotEquals(TokenPinCache.keyForAid(AID_A), TokenPinCache.keyForAid(AID_B));
    }

    @Test
    public void samePinValueIsStoredAsSeparateEntriesPerToken() {
        TokenPinCache cache = new TokenPinCache();
        cache.put(AID_A, new Passphrase("same-pin"), "card A");

        Assert.assertNull(cache.get(AID_B));
        cache.put(AID_B, new Passphrase("same-pin"), "card B");

        Assert.assertEquals(2, cache.size());
        Assert.assertNotNull(cache.get(AID_A));
        Assert.assertNotNull(cache.get(AID_B));
        Assert.assertNotEquals(cache.get(AID_A).getTokenAidKey(), cache.get(AID_B).getTokenAidKey());
    }

    @Test
    public void removingOneTokenKeepsOtherEntries() {
        TokenPinCache cache = new TokenPinCache();
        cache.put(AID_A, new Passphrase("111111"), "card A");
        cache.put(AID_B, new Passphrase("222222"), "card B");

        cache.remove(AID_A);

        Assert.assertNull(cache.get(AID_A));
        Assert.assertNotNull(cache.get(AID_B));
        Assert.assertEquals(1, cache.size());
    }

    @Test
    public void clearRemovesAllEntries() {
        TokenPinCache cache = new TokenPinCache();
        cache.put(AID_A, new Passphrase("111111"), "card A");
        cache.put(AID_B, new Passphrase("222222"), "card B");

        cache.clear();

        Assert.assertTrue(cache.isEmpty());
        Assert.assertNull(cache.get(AID_A));
        Assert.assertNull(cache.get(AID_B));
    }

    @Test
    public void entrySurvivesParcelableRoundTrip() {
        TokenPinCache.Entry entry = new TokenPinCache.Entry(
                AID_A, new Passphrase("123456"), "card A");
        Parcel parcel = Parcel.obtain();
        try {
            entry.writeToParcel(parcel, 0);
            parcel.setDataPosition(0);
            TokenPinCache.Entry restored = TokenPinCache.Entry.CREATOR.createFromParcel(parcel);

            Assert.assertArrayEquals(AID_A, restored.getTokenAid());
            Assert.assertEquals(new Passphrase("123456"), restored.getPassphrase());
            Assert.assertEquals("card A", restored.getLabel());
        } finally {
            parcel.recycle();
        }
    }
}
