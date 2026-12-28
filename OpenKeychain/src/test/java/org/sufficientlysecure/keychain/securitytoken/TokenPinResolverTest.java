package org.sufficientlysecure.keychain.securitytoken;

import org.junit.Assert;
import org.junit.Test;
import org.sufficientlysecure.keychain.securitytoken.TokenPinResolver.Decision;
import org.sufficientlysecure.keychain.securitytoken.TokenPinResolver.Status;
import org.sufficientlysecure.keychain.util.Passphrase;

public class TokenPinResolverTest {
    private static final byte[] AID_A = new byte[] { 1, 2, 3, 4 };
    private static final byte[] AID_B = new byte[] { 1, 2, 3, 5 };

    @Test
    public void freshCandidateCanBeUsedForFirstTap() {
        Passphrase freshPin = new Passphrase("123456");

        Decision decision = TokenPinResolver.resolve(AID_A, freshPin, null, false, null);

        Assert.assertEquals(Status.PIN_AVAILABLE, decision.getStatus());
        Assert.assertEquals(freshPin, decision.getPin());
        Assert.assertFalse(decision.isFromCache());
    }

    @Test
    public void cachedCandidateBoundToAnotherTokenIsNeverUsed() {
        Passphrase pinA = new Passphrase("123456");

        Decision decision = TokenPinResolver.resolve(AID_B, pinA, AID_A, true, null);

        Assert.assertEquals(Status.PIN_REQUIRED, decision.getStatus());
        Assert.assertFalse(decision.hasPin());
    }

    @Test
    public void cachedCandidateBoundToSameTokenIsUsed() {
        Passphrase pinA = new Passphrase("123456");

        Decision decision = TokenPinResolver.resolve(AID_A, pinA, AID_A, true, null);

        Assert.assertEquals(Status.PIN_AVAILABLE, decision.getStatus());
        Assert.assertEquals(pinA, decision.getPin());
        Assert.assertTrue(decision.isFromCache());
    }

    @Test
    public void candidateFromPostTapDialogIsBoundToThatToken() {
        Passphrase pinB = new Passphrase("654321");

        Decision decision = TokenPinResolver.resolve(AID_B, pinB, AID_B, false, null);

        Assert.assertEquals(Status.PIN_AVAILABLE, decision.getStatus());
        Assert.assertEquals(pinB, decision.getPin());
        Assert.assertFalse(decision.isFromCache());
    }

    @Test
    public void cacheEntryForTappedTokenIsUsedWithoutCandidate() {
        Passphrase pinB = new Passphrase("654321");

        Decision decision = TokenPinResolver.resolve(AID_B, null, null, false, pinB);

        Assert.assertEquals(Status.PIN_AVAILABLE, decision.getStatus());
        Assert.assertEquals(pinB, decision.getPin());
        Assert.assertTrue(decision.isFromCache());
    }

    @Test
    public void mismatchedCachedCandidateFallsBackToCacheForTappedTokenOnly() {
        Passphrase pinA = new Passphrase("111111");
        Passphrase pinB = new Passphrase("222222");

        Decision decision = TokenPinResolver.resolve(AID_B, pinA, AID_A, true, pinB);

        Assert.assertEquals(Status.PIN_AVAILABLE, decision.getStatus());
        Assert.assertEquals(pinB, decision.getPin());
        Assert.assertTrue(decision.isFromCache());
    }
}
