package org.sufficientlysecure.keychain.securitytoken.virtual;

import java.io.IOException;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Arrays;
import java.util.Collections;

import android.content.Context;
import androidx.annotation.Nullable;

import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openpgp.PGPSecretKey;
import org.bouncycastle.openpgp.PGPSecretKeyRing;
import org.bouncycastle.openpgp.jcajce.JcaPGPObjectFactory;
import org.bouncycastle.util.encoders.Hex;
import org.junit.After;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RuntimeEnvironment;
import org.sufficientlysecure.keychain.Constants;
import org.sufficientlysecure.keychain.KeychainTestRunner;
import org.sufficientlysecure.keychain.daos.KeyRepository;
import org.sufficientlysecure.keychain.daos.KeyWritableRepository;
import org.sufficientlysecure.keychain.operations.PromoteKeyOperation;
import org.sufficientlysecure.keychain.operations.results.PromoteKeyResult;
import org.sufficientlysecure.keychain.operations.results.SaveKeyringResult;
import org.sufficientlysecure.keychain.pgp.CanonicalizedPublicKey;
import org.sufficientlysecure.keychain.pgp.CanonicalizedSecretKey;
import org.sufficientlysecure.keychain.pgp.CanonicalizedSecretKey.SecretKeyType;
import org.sufficientlysecure.keychain.pgp.CanonicalizedSecretKeyRing;
import org.sufficientlysecure.keychain.pgp.SshPublicKey;
import org.sufficientlysecure.keychain.pgp.UncachedKeyRing;
import org.sufficientlysecure.keychain.securitytoken.OpenPgpCapabilities;
import org.sufficientlysecure.keychain.securitytoken.SecurityTokenConnection;
import org.sufficientlysecure.keychain.securitytoken.SecurityTokenSubkeyMatcher;
import org.sufficientlysecure.keychain.securitytoken.operations.SecurityTokenPsoSignTokenOp;
import org.sufficientlysecure.keychain.service.PromoteKeyringParcel;
import org.sufficientlysecure.keychain.service.input.CryptoInputParcel;
import org.sufficientlysecure.keychain.service.input.RequiredInputParcel;
import org.sufficientlysecure.keychain.ssh.AuthenticationData;
import org.sufficientlysecure.keychain.ssh.AuthenticationOperation;
import org.sufficientlysecure.keychain.ssh.AuthenticationParcel;
import org.sufficientlysecure.keychain.ssh.AuthenticationResult;
import org.sufficientlysecure.keychain.ui.util.KeyFormattingUtils;
import org.sufficientlysecure.keychain.util.Passphrase;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

@RunWith(KeychainTestRunner.class)
public class VirtualOpenPgpCardIntegrationTest {

    private static final String PIN = "123456";
    private static final byte[] AID_A = Hex.decode("D2760001240102000000012345670001");
    private static final byte[] AID_B = Hex.decode("D2760001240102000000012345670002");
    private static final byte[] AID_OTHER = Hex.decode("D2760001240102000000012345670009");

    private static VirtualCardTestKeys keys;
    private static VirtualCardTestKeys otherKeys;

    @BeforeClass
    public static void setUpOnce() throws Exception {
        org.bouncycastle.jce.provider.BouncyCastleProvider provider = new BouncyCastleProvider();
        java.security.Security.insertProviderAt(provider, 1);
        keys = VirtualCardTestKeys.generateMain();
        otherKeys = VirtualCardTestKeys.generateOtherMaster();
    }

    @After
    public void tearDown() {
        SecurityTokenConnection.clearCachedConnections();
    }

    @Test
    public void twoCardsPromoteAndAuthenticateWithMixedAlgorithms() throws Exception {
        Context context = RuntimeEnvironment.getApplication();
        savePublicRing(context, keys);

        VirtualOpenPgpCard cardA = buildCard(AID_A, keys.authEdDsaKey);
        VirtualOpenPgpCard cardB = buildCard(AID_B, keys.authEcDsaKey);

        promote(context, keys, cardA);
        promote(context, keys, cardB);

        KeyRepository keyRepository = KeyRepository.create(context);
        CanonicalizedSecretKeyRing secretRing = keyRepository.getCanonicalizedSecretKeyRing(keys.masterKeyId);
        CanonicalizedSecretKey edKey = secretRing.getSecretKey(keys.authEdDsaKeyId);
        CanonicalizedSecretKey ecKey = secretRing.getSecretKey(keys.authEcDsaKeyId);
        Assert.assertNotNull(edKey);
        Assert.assertNotNull(ecKey);
        assertEquals(SecretKeyType.DIVERT_TO_CARD, edKey.getSecretKeyTypeSuperExpensive());
        assertEquals(SecretKeyType.DIVERT_TO_CARD, ecKey.getSecretKeyTypeSuperExpensive());
        assertArrayEquals("card A serial must be kept for the EdDSA auth subkey", AID_A, edKey.getIv());
        assertArrayEquals("card B serial must be kept for the ECDSA auth subkey", AID_B, ecKey.getIv());

        byte[] challenge = "virtual-card-challenge".getBytes();
        byte[] signature = authenticateWithCard(context, cardA, keys.authEdDsaKeyId, challenge);
        verifyAuthenticationSignature(context, keys.masterKeyId, keys.authEdDsaKeyId, challenge, signature);

        signature = authenticateWithCard(context, cardB, keys.authEcDsaKeyId, challenge);
        verifyAuthenticationSignature(context, keys.masterKeyId, keys.authEcDsaKeyId, challenge, signature);

        // Requested subkey is ECDSA, but the token actually presented holds the EdDSA auth subkey.
        signature = authenticateWithCard(context, cardA, keys.authEcDsaKeyId, challenge);
        verifyAuthenticationSignature(context, keys.masterKeyId, keys.authEdDsaKeyId, challenge, signature);

        // Requested subkey is EdDSA, but the token actually presented holds the ECDSA auth subkey.
        signature = authenticateWithCard(context, cardB, keys.authEdDsaKeyId, challenge);
        verifyAuthenticationSignature(context, keys.masterKeyId, keys.authEcDsaKeyId, challenge, signature);
    }

    @Test
    public void masterKeyIdRequestAcceptsEitherAuthSubkeyToken() throws Exception {
        Context context = RuntimeEnvironment.getApplication();
        savePublicRing(context, keys);
        VirtualOpenPgpCard cardA = buildCard(AID_A, keys.authEdDsaKey);
        VirtualOpenPgpCard cardB = buildCard(AID_B, keys.authEcDsaKey);
        promote(context, keys, cardA);
        promote(context, keys, cardB);

        byte[] challenge = "master-key-id-auth".getBytes();
        byte[] signatureA = authenticateWithCard(context, cardA, null, challenge);
        verifyAuthenticationSignature(context, keys.masterKeyId, keys.authEdDsaKeyId, challenge, signatureA);

        byte[] signatureB = authenticateWithCard(context, cardB, null, challenge);
        verifyAuthenticationSignature(context, keys.masterKeyId, keys.authEcDsaKeyId, challenge, signatureB);
    }

    @Test
    public void rejectsDifferentMasterCardAndDifferentSubkeyForMasterRequest() throws Exception {
        Context context = RuntimeEnvironment.getApplication();
        savePublicRing(context, keys);
        savePublicRing(context, otherKeys);
        VirtualOpenPgpCard cardA = buildCard(AID_A, keys.authEdDsaKey);
        promote(context, keys, cardA);

        VirtualOpenPgpCard otherCard = VirtualOpenPgpCard.builder()
                .withAid(AID_OTHER)
                .withAuthKey(otherKeys.authEcDsaKey, VirtualCardTestKeys.KEY_PASSPHRASE)
                .build();
        promote(context, otherKeys, otherCard);

        KeyRepository keyRepository = KeyRepository.create(context);
        byte[] otherTokenFingerprint = otherCard.getAuthFingerprint();
        long otherTokenKeyId = KeyFormattingUtils.getKeyIdFromFingerprint(otherTokenFingerprint);

        // A different master key's token subkey is rejected by the matcher.
        try {
            SecurityTokenSubkeyMatcher.resolveTokenSubkey(keyRepository, keys.masterKeyId,
                    keys.authEdDsaKeyId, otherTokenKeyId,
                    SecurityTokenSubkeyMatcher.Usage.AUTHENTICATE);
            Assert.fail("different master key token must be rejected");
        } catch (IOException expected) {
            // expected
        }

        // A master-key operation (requiredSubKeyId == masterKeyId) rejects another subkey.
        try {
            SecurityTokenSubkeyMatcher.resolveTokenSubkey(keyRepository, keys.masterKeyId,
                    keys.masterKeyId, keys.authEdDsaKeyId,
                    SecurityTokenSubkeyMatcher.Usage.SIGN);
            Assert.fail("different subkey must be rejected when the master key is required");
        } catch (IOException expected) {
            // expected
        }

        // AuthenticationOperation also rejects a token subkey from a different master.
        AuthenticationData data = AuthenticationData.builder()
                .setAuthenticationMasterKeyId(keys.masterKeyId)
                .setAuthenticationSubKeyId(keys.authEdDsaKeyId)
                .setHashAlgorithm(HashAlgorithmTags.SHA256)
                .setAllowedAuthenticationKeyIds(Collections.singletonList(keys.masterKeyId))
                .build();
        AuthenticationParcel parcel = AuthenticationParcel.createAuthenticationParcel(data, "reject-test".getBytes());
        AuthenticationOperation operation = new AuthenticationOperation(context, keyRepository);
        CryptoInputParcel input = CryptoInputParcel.createCryptoInputParcel();
        AuthenticationResult pending = operation.execute(data, input, parcel);
        assertTrue(pending.isPending());

        CryptoInputParcel wrongMasterInput = pending.mCryptoInputParcel
                .withCryptoData(new byte[]{1}, new byte[]{2})
                .withSecurityTokenSubkeyId(otherTokenKeyId);
        AuthenticationResult rejected = operation.execute(data, wrongMasterInput, parcel);
        assertFalse("different master token must not authenticate", rejected.success());
    }

    @Test
    public void explicitAuthSubkeyRejectedForPublicOnlyAndMissingSecretRing() throws Exception {
        Context context = RuntimeEnvironment.getApplication();
        savePublicRing(context, keys);
        KeyRepository keyRepository = KeyRepository.create(context);

        // Public ring only: no secret ring exists.
        assertAuthRejected(context, keyRepository, keys.authEcDsaKeyId);

        // Secret ring exists (master + EdDSA auth), but the explicit ECDSA auth subkey is absent.
        PGPSecretKeyRing fullSecret = (PGPSecretKeyRing) new JcaPGPObjectFactory(
                keys.secretRing.getEncoded()).nextObject();
        PGPSecretKeyRing partialSecret = PGPSecretKeyRing.removeSecretKey(fullSecret, keys.authEcDsaKey);
        UncachedKeyRing partialRing = UncachedKeyRing.decodeFromData(partialSecret.getEncoded());
        KeyWritableRepository writableRepository = KeyWritableRepository.create(context);
        SaveKeyringResult saveResult = writableRepository.saveSecretKeyRing(partialRing);
        assertTrue("partial secret ring must be accepted for this test", saveResult.success());

        CanonicalizedSecretKeyRing secretRing =
                keyRepository.getCanonicalizedSecretKeyRing(keys.masterKeyId);
        Assert.assertNull("ECDSA auth key must not exist in the partial secret ring",
                secretRing.getSecretKey(keys.authEcDsaKeyId));

        assertAuthRejected(context, keyRepository, keys.authEcDsaKeyId);
    }

    private static void assertAuthRejected(Context context, KeyRepository keyRepository, long authSubKeyId) {
        AuthenticationData data = AuthenticationData.builder()
                .setAuthenticationMasterKeyId(keys.masterKeyId)
                .setAuthenticationSubKeyId(authSubKeyId)
                .setHashAlgorithm(HashAlgorithmTags.SHA256)
                .setAllowedAuthenticationKeyIds(Collections.singletonList(keys.masterKeyId))
                .build();
        AuthenticationParcel parcel = AuthenticationParcel.createAuthenticationParcel(data, "no-secret".getBytes());
        AuthenticationOperation operation = new AuthenticationOperation(context, keyRepository);
        AuthenticationResult result = operation.execute(data, CryptoInputParcel.createCryptoInputParcel(), parcel);
        assertFalse("explicit auth subkey without secret key must fail", result.success());
    }

    private byte[] authenticateWithCard(Context context, VirtualOpenPgpCard card,
            @Nullable Long requestedSubKeyId, byte[] challenge) throws Exception {
        KeyRepository keyRepository = KeyRepository.create(context);
        long requestedOrEffectiveSubKeyId = requestedSubKeyId != null
                ? requestedSubKeyId
                : keyRepository.getEffectiveAuthenticationKeyId(keys.masterKeyId);

        AuthenticationData.Builder authDataBuilder = AuthenticationData.builder()
                .setAuthenticationMasterKeyId(keys.masterKeyId)
                .setAuthenticationSubKeyId(requestedOrEffectiveSubKeyId)
                .setHashAlgorithm(HashAlgorithmTags.SHA256)
                .setAllowedAuthenticationKeyIds(Collections.singletonList(keys.masterKeyId));
        AuthenticationData data = authDataBuilder.build();
        AuthenticationParcel authParcel = AuthenticationParcel.createAuthenticationParcel(data, challenge);

        AuthenticationOperation operation = new AuthenticationOperation(context, keyRepository);
        CryptoInputParcel input = CryptoInputParcel.createCryptoInputParcel();
        AuthenticationResult pending = operation.execute(data, input, authParcel);
        assertTrue("authentication must request token interaction", pending.isPending());
        RequiredInputParcel requiredInput = pending.getRequiredInputParcel();
        assertNotNull(requiredInput);
        assertNotNull("pending auth must carry the raw challenge", requiredInput.getAuthChallenge());
        assertArrayEquals(challenge, requiredInput.getAuthChallenge());

        card.release();
        SecurityTokenConnection.clearCachedConnections();
        SecurityTokenConnection connection =
                SecurityTokenConnection.getInstanceForTransport(card, new Passphrase(PIN));
        connection.connectIfNecessary(context);
        OpenPgpCapabilities capabilities = connection.getOpenPgpCapabilities();
        long tokenKeyId = KeyFormattingUtils.getKeyIdFromFingerprint(capabilities.getFingerprintAuth());
        long resolvedKeyId = SecurityTokenSubkeyMatcher.resolveTokenSubkey(keyRepository,
                requiredInput.getMasterKeyId(), requiredInput.getSubKeyId(), tokenKeyId,
                SecurityTokenSubkeyMatcher.Usage.AUTHENTICATE);
        assertEquals(tokenKeyId, resolvedKeyId);

        CanonicalizedSecretKey tokenKey = keyRepository.getCanonicalizedSecretKeyRing(keys.masterKeyId)
                .getSecretKey(tokenKeyId);
        Assert.assertNotNull(tokenKey);
        int hashAlgorithm = requiredInput.mSignAlgos[0];
        byte[] signingInput = AuthenticationOperation.getAuthenticationSigningInput(
                tokenKey.getAlgorithm(), hashAlgorithm, requiredInput.getAuthChallenge());
        byte[] signedHash = SecurityTokenPsoSignTokenOp.create(connection)
                .calculateAuthenticationSignature(signingInput, hashAlgorithm);

        CryptoInputParcel secondInput = pending.mCryptoInputParcel
                .withCryptoData(signingInput, signedHash)
                .withSecurityTokenSubkeyId(tokenKeyId);
        AuthenticationResult result = operation.execute(data, secondInput, authParcel);
        assertTrue("authentication must succeed with virtual card", result.success());
        return result.getSignature();
    }

    private static void verifyAuthenticationSignature(Context context, long masterKeyId, long actualSubKeyId,
            byte[] challenge, byte[] signature) throws Exception {
        KeyRepository keyRepository = KeyRepository.create(context);
        CanonicalizedPublicKey publicKey = keyRepository.getCanonicalizedPublicKeyRing(masterKeyId)
                .getPublicKey(actualSubKeyId);
        Assert.assertNotNull(publicKey);

        String signatureAlgorithm;
        switch (publicKey.getAlgorithm()) {
            case PublicKeyAlgorithmTags.EDDSA:
                signatureAlgorithm = "Ed25519";
                break;
            case PublicKeyAlgorithmTags.ECDSA:
                signatureAlgorithm = "SHA256withECDSA";
                break;
            default:
                throw new AssertionError("unexpected test auth algorithm " + publicKey.getAlgorithm());
        }
        Signature verifier = Signature.getInstance(signatureAlgorithm,
                Constants.BOUNCY_CASTLE_PROVIDER_NAME);
        PublicKey jcaPublicKey = publicKey.getJcaPublicKey();
        verifier.initVerify(jcaPublicKey);
        verifier.update(challenge);
        assertTrue("SSH auth signature must verify with actual token subkey", verifier.verify(signature));

        String sshPublicKey = new SshPublicKey(publicKey).getEncodedKey();
        assertTrue(sshPublicKey.startsWith("ssh-ed25519 ") || sshPublicKey.startsWith("ecdsa-sha2-"));
    }

    private static VirtualOpenPgpCard buildCard(byte[] aid, PGPSecretKey authKey) throws IOException {
        return VirtualOpenPgpCard.builder()
                .withAid(aid)
                .withAuthKey(authKey, VirtualCardTestKeys.KEY_PASSPHRASE)
                .withUserId("Virtual Card " + String.valueOf(aid[aid.length - 1] & 0xff))
                .build();
    }

    private static void savePublicRing(Context context, VirtualCardTestKeys testKeys) throws Exception {
        KeyWritableRepository repository = KeyWritableRepository.create(context);
        SaveKeyringResult result = repository.savePublicKeyRing(testKeys.secretRing.extractPublicKeyRing(), null);
        assertTrue("saving public ring must succeed", result.success());
    }

    private static void promote(Context context, VirtualCardTestKeys testKeys, VirtualOpenPgpCard card)
            throws Exception {
        KeyWritableRepository repository = KeyWritableRepository.create(context);
        PromoteKeyOperation operation = new PromoteKeyOperation(context, repository, null, null);
        PromoteKeyResult result = operation.execute(PromoteKeyringParcel.createPromoteKeyringParcel(
                testKeys.masterKeyId, card.getAid(), Arrays.asList(card.getAuthFingerprint())), null);
        assertTrue("promoting virtual card must succeed", result.success());
    }
}
