package org.sufficientlysecure.keychain.remote;

import java.util.Arrays;
import java.util.Collections;

import org.junit.Assert;
import org.junit.Test;
import org.sufficientlysecure.keychain.remote.AllowedKeysPolicy.Decision;
import org.sufficientlysecure.keychain.remote.AllowedKeysPolicy.DenialReason;

public class AllowedKeysPolicyTest {
    private static final long KEY_A = 0x1111222233334444L;
    private static final long KEY_B = 0x5555666677778888L;

    @Test
    public void nullAllowedKeyIdsAllowsEveryKey() {
        AllowedKeysPolicy policy = new AllowedKeysPolicy(null);

        Decision decision = policy.check(KEY_A);

        Assert.assertFalse(policy.hasRestrictions());
        Assert.assertTrue(decision.isAllowed());
        Assert.assertNull(decision.getDenialReason());
        Assert.assertTrue(policy.isAllowed(KEY_B));
    }

    @Test
    public void nonNullAllowedKeyIdsAllowsOnlyListedKeys() {
        AllowedKeysPolicy policy = new AllowedKeysPolicy(Arrays.asList(KEY_A));

        Decision allowed = policy.check(KEY_A);
        Decision denied = policy.check(KEY_B);

        Assert.assertTrue(policy.hasRestrictions());
        Assert.assertTrue(allowed.isAllowed());
        Assert.assertNull(allowed.getDenialReason());
        Assert.assertFalse(denied.isAllowed());
        Assert.assertEquals(DenialReason.KEY_NOT_ALLOWED, denied.getDenialReason());
        Assert.assertFalse(policy.isAllowed(KEY_B));
    }

    @Test
    public void emptyAllowedKeyIdsDeniesEveryKey() {
        AllowedKeysPolicy policy = new AllowedKeysPolicy(Collections.emptySet());

        Assert.assertTrue(policy.hasRestrictions());
        Assert.assertFalse(policy.isAllowed(KEY_A));
        Assert.assertEquals(DenialReason.KEY_NOT_ALLOWED, policy.check(KEY_A).getDenialReason());
    }
}
