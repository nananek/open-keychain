package org.sufficientlysecure.keychain.securitytoken.virtual;

import java.io.IOException;
import java.security.MessageDigest;
import java.util.Arrays;

import android.content.Context;
import androidx.annotation.Nullable;
import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.After;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RuntimeEnvironment;
import org.sufficientlysecure.keychain.KeychainTestRunner;
import org.sufficientlysecure.keychain.securitytoken.CardException;
import org.sufficientlysecure.keychain.securitytoken.SecurityTokenConnection;
import org.sufficientlysecure.keychain.securitytoken.TokenPinResolver;
import org.sufficientlysecure.keychain.securitytoken.TokenPinResolver.Decision;
import org.sufficientlysecure.keychain.securitytoken.TokenPinResolver.Status;
import org.sufficientlysecure.keychain.securitytoken.operations.SecurityTokenPsoSignTokenOp;
import org.sufficientlysecure.keychain.service.TokenPinCache;
import org.sufficientlysecure.keychain.util.Passphrase;

@RunWith(KeychainTestRunner.class)
public class VirtualCardPinCacheIntegrationTest {
    private static final byte[] AID_A = new byte[] {
            (byte) 0xD2, 0x76, 0x00, 0x01, 0x24, 0x01, 0x02, 0x00,
            0x00, 0x00, 0x01, 0x23, 0x45, 0x67, 0x00, 0x01 };
    private static final byte[] AID_B = new byte[] {
            (byte) 0xD2, 0x76, 0x00, 0x01, 0x24, 0x01, 0x02, 0x00,
            0x00, 0x00, 0x01, 0x23, 0x45, 0x67, 0x00, 0x02 };
    private static final String PIN_A = "123456";
    private static final String PIN_B = "654321";

    private static VirtualCardTestKeys keys;

    @BeforeClass
    public static void setUpOnce() throws Exception {
        java.security.Security.insertProviderAt(new BouncyCastleProvider(), 1);
        keys = VirtualCardTestKeys.generateMain();
    }

    @After
    public void tearDown() {
        SecurityTokenConnection.clearCachedConnections();
    }

    @Test
    public void twoCardsOnSameMasterKeyHaveIndependentPinCacheEntries() throws Exception {
        VirtualOpenPgpCard cardA = buildCard(AID_A, PIN_A, keys.authEdDsaKey);
        VirtualOpenPgpCard cardB = buildCard(AID_B, PIN_B, keys.authEcDsaKey);
        TokenPinCache cache = new TokenPinCache();

        // First use: PIN was typed in the pre-tap dialog (fresh, not bound to a token yet).
        Passphrase enteredPinA = new Passphrase(PIN_A);
        FlowResult resultA = tapAndAuthenticate(cardA, enteredPinA, null, false, cache);
        Assert.assertEquals(FlowStatus.SUCCESS, resultA.status);
        Assert.assertEquals(1, cache.size());
        Assert.assertNotNull(cache.get(AID_A));

        // Next operation with the single cached PIN preloaded, but the user taps card B.
        TokenPinCache.Entry cachedA = cache.get(AID_A);
        FlowResult resultB = tapAndAuthenticate(cardB, cachedA.getPassphrase(),
                cachedA.getTokenAid(), true, cache);
        Assert.assertEquals(FlowStatus.PIN_REQUIRED, resultB.status);
        Assert.assertEquals("card B must not consume a PIN retry", 3, cardB.getPw1TriesLeft());
        Assert.assertNull("card B must not get an entry from card A's PIN", cache.get(AID_B));
        Assert.assertEquals(1, cache.size());

        // After the post-tap PIN prompt, the user enters card B's PIN and taps it again.
        Passphrase enteredPinB = new Passphrase(PIN_B);
        FlowResult resultBWithPin = tapAndAuthenticate(cardB, enteredPinB, AID_B, false, cache);
        Assert.assertEquals(FlowStatus.SUCCESS, resultBWithPin.status);
        Assert.assertEquals(3, cardB.getPw1TriesLeft());
        Assert.assertEquals(2, cache.size());
        Assert.assertEquals(enteredPinA, cache.get(AID_A).getPassphrase());
        Assert.assertEquals(enteredPinB, cache.get(AID_B).getPassphrase());

        // With both cards cached, neither card prompts again.
        Assert.assertEquals(FlowStatus.SUCCESS,
                tapAndAuthenticate(cardA, null, null, false, cache).status);
        Assert.assertEquals(FlowStatus.SUCCESS,
                tapAndAuthenticate(cardB, null, null, false, cache).status);
    }

    @Test
    public void samePinValueOnTwoCardsStillCreatesSeparateEntries() throws Exception {
        VirtualOpenPgpCard cardA = buildCard(AID_A, PIN_A, keys.authEdDsaKey);
        VirtualOpenPgpCard cardB = buildCard(AID_B, PIN_A, keys.authEcDsaKey);
        TokenPinCache cache = new TokenPinCache();
        Passphrase samePin = new Passphrase(PIN_A);

        cache.put(AID_A, samePin, "card A");

        // Even though the values are equal, card B has no entry and must prompt instead of
        // receiving card A's PIN.
        FlowResult resultB = tapAndAuthenticate(cardB, null, null, false, cache);
        Assert.assertEquals(FlowStatus.PIN_REQUIRED, resultB.status);
        Assert.assertEquals(3, cardB.getPw1TriesLeft());
        Assert.assertEquals(1, cache.size());

        FlowResult resultBWithPin = tapAndAuthenticate(cardB,
                new Passphrase(PIN_A), AID_B, false, cache);
        Assert.assertEquals(FlowStatus.SUCCESS, resultBWithPin.status);
        Assert.assertEquals(2, cache.size());
        Assert.assertNotEquals(cache.get(AID_A).getTokenAidKey(), cache.get(AID_B).getTokenAidKey());
        Assert.assertEquals(cache.get(AID_A).getPassphrase(), cache.get(AID_B).getPassphrase());
    }

    @Test
    public void screenOffClearRequiresPinInputAgain() throws Exception {
        VirtualOpenPgpCard cardA = buildCard(AID_A, PIN_A, keys.authEdDsaKey);
        TokenPinCache cache = new TokenPinCache();

        Assert.assertEquals(FlowStatus.SUCCESS, tapAndAuthenticate(
                cardA, new Passphrase(PIN_A), null, false, cache).status);
        Assert.assertEquals(1, cache.size());

        // ACTION_SCREEN_OFF clears the token PIN cache (screen-off handler calls clear()).
        cache.clear();

        FlowResult withoutPin = tapAndAuthenticate(cardA, null, null, false, cache);
        Assert.assertEquals(FlowStatus.PIN_REQUIRED, withoutPin.status);
        Assert.assertEquals(3, cardA.getPw1TriesLeft());
        Assert.assertTrue(cache.isEmpty());

        Assert.assertEquals(FlowStatus.SUCCESS, tapAndAuthenticate(
                cardA, new Passphrase(PIN_A), AID_A, false, cache).status);
        Assert.assertEquals(1, cache.size());
    }

    @Test
    public void wrongPinReportsCardErrorAndClearsCachedEntry() throws Exception {
        VirtualOpenPgpCard cardA = buildCard(AID_A, PIN_A, keys.authEdDsaKey);
        TokenPinCache cache = new TokenPinCache();
        cache.put(AID_A, new Passphrase("000000"), "card A");

        FlowResult wrongResult = tapAndAuthenticate(cardA, null, null, false, cache);

        Assert.assertEquals(FlowStatus.PIN_REJECTED, wrongResult.status);
        Assert.assertNotNull(wrongResult.error);
        int expectedTries = 2;
        Assert.assertEquals(0x63C0 | expectedTries, wrongResult.error.getResponseCode());
        Assert.assertEquals(expectedTries, cardA.getPw1TriesLeft());
        Assert.assertNull("failed PIN entry must be cleared", cache.get(AID_A));

        FlowResult retry = tapAndAuthenticate(cardA, new Passphrase(PIN_A), AID_A, false, cache);
        Assert.assertEquals(FlowStatus.SUCCESS, retry.status);
        Assert.assertEquals(3, cardA.getPw1TriesLeft());
        Assert.assertNotNull(cache.get(AID_A));
    }

    private enum FlowStatus {
        SUCCESS,
        PIN_REQUIRED,
        PIN_REJECTED
    }

    private static final class FlowResult {
        final FlowStatus status;
        @Nullable
        final CardException error;

        FlowResult(FlowStatus status, @Nullable CardException error) {
            this.status = status;
            this.error = error;
        }
    }

    private static VirtualOpenPgpCard buildCard(byte[] aid, String pin,
            org.bouncycastle.openpgp.PGPSecretKey authKey) throws IOException {
        return VirtualOpenPgpCard.builder()
                .withAid(aid)
                .withPin(pin)
                .withAuthKey(authKey, VirtualCardTestKeys.KEY_PASSPHRASE)
                .build();
    }

    private FlowResult tapAndAuthenticate(VirtualOpenPgpCard card,
            @Nullable Passphrase candidatePin, @Nullable byte[] candidatePinTokenAid,
            boolean candidateFromCache, TokenPinCache cache) throws Exception {
        Context context = RuntimeEnvironment.getApplication();
        card.release();
        SecurityTokenConnection.clearCachedConnections();
        SecurityTokenConnection connection =
                SecurityTokenConnection.getInstanceForTransport(card, null);
        try {
            connection.connectIfNecessary(context);
            byte[] tokenAid = connection.getOpenPgpCapabilities().getAid().clone();

            TokenPinCache.Entry cachedEntry = cache.get(tokenAid);
            Decision decision = TokenPinResolver.resolve(tokenAid, candidatePin,
                    candidatePinTokenAid, candidateFromCache,
                    cachedEntry != null ? cachedEntry.getPassphrase() : null);
            if (!decision.hasPin()) {
                connection.disconnect();
                return new FlowResult(FlowStatus.PIN_REQUIRED, null);
            }

            connection.updateCachedPin(decision.getPin());
            try {
                byte[] hash = MessageDigest.getInstance("SHA-256")
                        .digest("pin-cache-test".getBytes());
                SecurityTokenPsoSignTokenOp.create(connection)
                        .calculateAuthenticationSignature(hash, HashAlgorithmTags.SHA256);
            } catch (CardException e) {
                cache.remove(tokenAid);
                connection.disconnect();
                return new FlowResult(FlowStatus.PIN_REJECTED, e);
            }

            if (!decision.isFromCache() && connection.isPw1PinVerified()) {
                cache.put(tokenAid, decision.getPin(), "test token");
            }
            connection.disconnect();
            return new FlowResult(FlowStatus.SUCCESS, null);
        } catch (Exception e) {
            connection.disconnect();
            throw e;
        }
    }
}
