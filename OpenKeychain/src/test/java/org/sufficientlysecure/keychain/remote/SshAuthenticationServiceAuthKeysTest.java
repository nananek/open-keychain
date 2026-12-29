package org.sufficientlysecure.keychain.remote;

import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;

import android.content.Context;
import android.content.Intent;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openpgp.PGPSecretKey;
import org.bouncycastle.openpgp.PGPSecretKeyRing;
import org.bouncycastle.openpgp.jcajce.JcaPGPObjectFactory;
import org.bouncycastle.util.encoders.Hex;
import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.openintents.ssh.authentication.ISshAuthenticationService;
import org.openintents.ssh.authentication.SshAuthenticationApi;
import org.openintents.ssh.authentication.SshAuthenticationApiError;
import org.robolectric.Robolectric;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.shadows.ShadowLog;
import org.sufficientlysecure.keychain.KeychainTestRunner;
import org.sufficientlysecure.keychain.daos.KeyRepository;
import org.sufficientlysecure.keychain.daos.KeyWritableRepository;
import org.sufficientlysecure.keychain.model.UnifiedKeyInfo;
import org.sufficientlysecure.keychain.operations.PromoteKeyOperation;
import org.sufficientlysecure.keychain.operations.results.PromoteKeyResult;
import org.sufficientlysecure.keychain.operations.results.SaveKeyringResult;
import org.sufficientlysecure.keychain.pgp.CanonicalizedSecretKey;
import org.sufficientlysecure.keychain.pgp.CanonicalizedSecretKey.SecretKeyType;
import org.sufficientlysecure.keychain.pgp.CanonicalizedSecretKeyRing;
import org.sufficientlysecure.keychain.pgp.UncachedKeyRing;
import org.sufficientlysecure.keychain.securitytoken.SecurityTokenConnection;
import org.sufficientlysecure.keychain.securitytoken.TokenKeyStore;
import org.sufficientlysecure.keychain.securitytoken.virtual.VirtualCardTestKeys;
import org.sufficientlysecure.keychain.securitytoken.virtual.VirtualOpenPgpCard;
import org.sufficientlysecure.keychain.service.PromoteKeyringParcel;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.mockito.Matchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

@RunWith(KeychainTestRunner.class)
public class SshAuthenticationServiceAuthKeysTest {

    private static final String PIN = "123456";
    private static final byte[] AID_A = Hex.decode("D2760001240102000000012345670001");
    private static final byte[] AID_B = Hex.decode("D2760001240102000000012345670002");

    private static VirtualCardTestKeys keys;

    private Context context;
    private SshAuthenticationService service;
    private KeyRepository keyRepository;

    @BeforeClass
    public static void setUpOnce() throws Exception {
        java.security.Security.insertProviderAt(new BouncyCastleProvider(), 1);
        keys = VirtualCardTestKeys.generateMain();
    }

    @Before
    public void setUp() throws Exception {
        ShadowLog.stream = System.out;
        context = RuntimeEnvironment.getApplication();
        keyRepository = KeyRepository.create(context);

        service = Robolectric.buildService(SshAuthenticationService.class).create().get();
        ApiPermissionHelper apiPermissionHelper = mock(ApiPermissionHelper.class);
        when(apiPermissionHelper.checkPermission(any(Intent.class)))
                .thenReturn(ApiPermissionHelper.PermissionResult.allowed());
        when(apiPermissionHelper.getAllowedKeyIdsForCurrentCaller()).thenReturn(new HashSet<>());
        when(apiPermissionHelper.getCurrentCallingPackage()).thenReturn("test.package");
        setField(service, "mKeyRepository", keyRepository);
        setField(service, "mApiPermissionHelper", apiPermissionHelper);
    }

    @After
    public void tearDown() {
        SecurityTokenConnection.clearCachedConnections();
    }

    @Test
    public void getAuthKeysListsOnlyUsableAuthSubkeys() throws Exception {
        saveSecretRing(keys.secretRing);

        Intent result = execute(getAuthKeysRequest(String.valueOf(keys.masterKeyId)));

        assertEquals(SshAuthenticationApi.RESULT_CODE_SUCCESS,
                result.getIntExtra(SshAuthenticationApi.EXTRA_RESULT_CODE, -1));
        String[] keyIds = result.getStringArrayExtra(SshAuthenticationApi.EXTRA_KEY_IDS);
        String[] descriptions =
                result.getStringArrayExtra(SshAuthenticationApi.EXTRA_KEY_DESCRIPTIONS);
        assertNotNull(keyIds);
        assertNotNull(descriptions);
        assertEquals(keyIds.length, descriptions.length);
        assertEquals(2, keyIds.length);

        long effective = keyRepository.getEffectiveAuthenticationKeyId(keys.masterKeyId);
        assertEquals(String.valueOf(effective), keyIds[0]);
        assertEquals(sorted(new String[] {
                String.valueOf(keys.authEdDsaKeyId), String.valueOf(keys.authEcDsaKeyId) }), sorted(keyIds));

        UnifiedKeyInfo unifiedKeyInfo = keyRepository.getUnifiedKeyInfo(keys.masterKeyId);
        assertNotNull(unifiedKeyInfo);
        assertEquals(unifiedKeyInfo.user_id() + " (" + Long.toHexString(keys.authEdDsaKeyId) + ")",
                descriptionForKey(descriptions, keyIds, keys.authEdDsaKeyId));
        assertEquals(unifiedKeyInfo.user_id() + " (" + Long.toHexString(keys.authEcDsaKeyId) + ")",
                descriptionForKey(descriptions, keyIds, keys.authEcDsaKeyId));
        assertTrue(!descriptions[0].equals(descriptions[1]));

        String encryptEcdhKeyId = String.valueOf(keys.encryptEcdhKey.getKeyID());
        String encryptRsaKeyId = String.valueOf(keys.encryptRsaKey.getKeyID());
        assertTrue(!Arrays.asList(keyIds).contains(encryptEcdhKeyId));
        assertTrue(!Arrays.asList(keyIds).contains(encryptRsaKeyId));
    }

    @Test
    public void getAuthKeysListsBothDivertedAuthSubkeysAfterPromotingTwoCards() throws Exception {
        savePublicRing(keys);
        promote(keys, buildCard(AID_A, keys.authEdDsaKey));
        promote(keys, buildCard(AID_B, keys.authEcDsaKey));

        CanonicalizedSecretKeyRing secretRing =
                keyRepository.getCanonicalizedSecretKeyRing(keys.masterKeyId);
        CanonicalizedSecretKey edKey = secretRing.getSecretKey(keys.authEdDsaKeyId);
        CanonicalizedSecretKey ecKey = secretRing.getSecretKey(keys.authEcDsaKeyId);
        assertNotNull(edKey);
        assertNotNull(ecKey);
        assertEquals(SecretKeyType.DIVERT_TO_CARD, edKey.getSecretKeyTypeSuperExpensive());
        assertEquals(SecretKeyType.DIVERT_TO_CARD, ecKey.getSecretKeyTypeSuperExpensive());

        Intent result = execute(getAuthKeysRequest(String.valueOf(keys.masterKeyId)));

        assertEquals(SshAuthenticationApi.RESULT_CODE_SUCCESS,
                result.getIntExtra(SshAuthenticationApi.EXTRA_RESULT_CODE, -1));
        String[] keyIds = result.getStringArrayExtra(SshAuthenticationApi.EXTRA_KEY_IDS);
        assertNotNull(keyIds);
        assertEquals(sorted(new String[] {
                String.valueOf(keys.authEdDsaKeyId), String.valueOf(keys.authEcDsaKeyId) }), sorted(keyIds));
    }

    @Test
    public void getAuthKeysListsOnlyDivertedAuthSubkeyAfterPartialPromote() throws Exception {
        savePublicRing(keys);
        promote(keys, buildCard(AID_A, keys.authEdDsaKey));

        CanonicalizedSecretKeyRing secretRing =
                keyRepository.getCanonicalizedSecretKeyRing(keys.masterKeyId);
        assertEquals(SecretKeyType.DIVERT_TO_CARD,
                secretRing.getSecretKey(keys.authEdDsaKeyId).getSecretKeyTypeSuperExpensive());
        assertEquals(SecretKeyType.GNU_DUMMY,
                secretRing.getSecretKey(keys.authEcDsaKeyId).getSecretKeyTypeSuperExpensive());

        Intent result = execute(getAuthKeysRequest(String.valueOf(keys.masterKeyId)));

        assertEquals(SshAuthenticationApi.RESULT_CODE_SUCCESS,
                result.getIntExtra(SshAuthenticationApi.EXTRA_RESULT_CODE, -1));
        assertArrayEquals(new String[] { String.valueOf(keys.authEdDsaKeyId) },
                result.getStringArrayExtra(SshAuthenticationApi.EXTRA_KEY_IDS));
        assertArrayEquals(new String[] {
                        "Virtual Card Test <virtual@example.invalid> (" + Long.toHexString(keys.authEdDsaKeyId) + ")" },
                result.getStringArrayExtra(SshAuthenticationApi.EXTRA_KEY_DESCRIPTIONS));
    }

    @Test
    public void getAuthKeysWithOnlyGnuDummySecretSubkeysReturnsNoAuthKey() throws Exception {
        savePublicRing(keys);
        promote(keys, AID_A, Collections.<byte[]>emptyList());

        CanonicalizedSecretKeyRing secretRing =
                keyRepository.getCanonicalizedSecretKeyRing(keys.masterKeyId);
        assertEquals(SecretKeyType.GNU_DUMMY,
                secretRing.getSecretKey(keys.authEdDsaKeyId).getSecretKeyTypeSuperExpensive());
        assertEquals(SecretKeyType.GNU_DUMMY,
                secretRing.getSecretKey(keys.authEcDsaKeyId).getSecretKeyTypeSuperExpensive());

        Intent result = execute(getAuthKeysRequest(String.valueOf(keys.masterKeyId)));

        assertErrorCode(SshAuthenticationApiError.NO_AUTH_KEY, result);
    }

    @Test
    public void getAuthKeysIncludesLearnedTokenSerialsAndEmptyForUnknown() throws Exception {
        saveSecretRing(keys.secretRing);
        TokenKeyStore tokenKeyStore = new TokenKeyStore(context);
        tokenKeyStore.clear();
        String learnedSerial = "36870798";
        tokenKeyStore.recordMapping(learnedSerial, keys.authEdDsaKeyId);

        Intent result = execute(getAuthKeysRequest(String.valueOf(keys.masterKeyId)));

        assertEquals(SshAuthenticationApi.RESULT_CODE_SUCCESS,
                result.getIntExtra(SshAuthenticationApi.EXTRA_RESULT_CODE, -1));
        String[] keyIds = result.getStringArrayExtra(SshAuthenticationApi.EXTRA_KEY_IDS);
        String[] tokenSerials =
                result.getStringArrayExtra(SshAuthenticationApi.EXTRA_KEY_TOKEN_SERIALS);
        assertNotNull(keyIds);
        assertNotNull(tokenSerials);
        assertEquals(keyIds.length, tokenSerials.length);
        for (int i = 0; i < keyIds.length; i++) {
            String expected = keyIds[i].equals(String.valueOf(keys.authEdDsaKeyId)) ? learnedSerial : "";
            assertEquals(expected, tokenSerials[i]);
        }
        tokenKeyStore.clear();
    }

    @Test
    public void getAuthKeysWithAuthSubkeyIdReturnsSameListAsMaster() throws Exception {
        saveSecretRing(keys.secretRing);

        Intent masterResult = execute(getAuthKeysRequest(String.valueOf(keys.masterKeyId)));
        Intent subkeyResult = execute(getAuthKeysRequest(String.valueOf(keys.authEcDsaKeyId)));

        assertEquals(SshAuthenticationApi.RESULT_CODE_SUCCESS,
                masterResult.getIntExtra(SshAuthenticationApi.EXTRA_RESULT_CODE, -1));
        assertEquals(SshAuthenticationApi.RESULT_CODE_SUCCESS,
                subkeyResult.getIntExtra(SshAuthenticationApi.EXTRA_RESULT_CODE, -1));
        assertArrayEquals(masterResult.getStringArrayExtra(SshAuthenticationApi.EXTRA_KEY_IDS),
                subkeyResult.getStringArrayExtra(SshAuthenticationApi.EXTRA_KEY_IDS));
        assertArrayEquals(masterResult.getStringArrayExtra(SshAuthenticationApi.EXTRA_KEY_DESCRIPTIONS),
                subkeyResult.getStringArrayExtra(SshAuthenticationApi.EXTRA_KEY_DESCRIPTIONS));
    }

    @Test
    public void getAuthKeysWithMissingOrMalformedKeyIdReturnsNoKeyId() throws Exception {
        Intent missing = new Intent(SshAuthenticationApi.ACTION_GET_AUTH_KEYS);
        missing.putExtra(SshAuthenticationApi.EXTRA_API_VERSION, SshAuthenticationApi.API_VERSION);
        assertErrorCode(SshAuthenticationApiError.NO_KEY_ID, execute(missing));

        assertErrorCode(SshAuthenticationApiError.NO_KEY_ID,
                execute(getAuthKeysRequest("not-a-key-id")));
    }

    @Test
    public void getAuthKeysWithUnknownMasterReturnsNoSuchKey() throws Exception {
        Intent result = execute(getAuthKeysRequest(String.valueOf(0x1234567890ABCDEFL)));

        assertErrorCode(SshAuthenticationApiError.NO_SUCH_KEY, result);
    }

    @Test
    public void getAuthKeysWithoutUsableAuthSubkeyReturnsNoAuthKey() throws Exception {
        savePublicRing(keys);
        assertErrorCode(SshAuthenticationApiError.NO_AUTH_KEY,
                execute(getAuthKeysRequest(String.valueOf(keys.masterKeyId))));
    }

    @Test
    public void getAuthKeysExcludesAuthSubkeyWithoutSecret() throws Exception {
        savePublicRing(keys);

        PGPSecretKeyRing fullSecret = (PGPSecretKeyRing) new JcaPGPObjectFactory(
                keys.secretRing.getEncoded()).nextObject();
        PGPSecretKeyRing partialSecret = PGPSecretKeyRing.removeSecretKey(fullSecret, keys.authEcDsaKey);
        UncachedKeyRing partialRing = UncachedKeyRing.decodeFromData(partialSecret.getEncoded());
        saveSecretRing(partialRing);

        Intent result = execute(getAuthKeysRequest(String.valueOf(keys.masterKeyId)));

        assertEquals(SshAuthenticationApi.RESULT_CODE_SUCCESS,
                result.getIntExtra(SshAuthenticationApi.EXTRA_RESULT_CODE, -1));
        assertArrayEquals(new String[] { String.valueOf(keys.authEdDsaKeyId) },
                result.getStringArrayExtra(SshAuthenticationApi.EXTRA_KEY_IDS));
    }

    private static Intent getAuthKeysRequest(String keyId) {
        Intent request = new Intent(SshAuthenticationApi.ACTION_GET_AUTH_KEYS);
        request.putExtra(SshAuthenticationApi.EXTRA_API_VERSION, SshAuthenticationApi.API_VERSION);
        request.putExtra(SshAuthenticationApi.EXTRA_KEY_ID, keyId);
        return request;
    }

    private Intent execute(Intent request) throws Exception {
        ISshAuthenticationService binder = (ISshAuthenticationService) service.onBind(request);
        return binder.execute(request);
    }

    private static void assertErrorCode(int expectedError, Intent result) {
        assertEquals(SshAuthenticationApi.RESULT_CODE_ERROR,
                result.getIntExtra(SshAuthenticationApi.EXTRA_RESULT_CODE, -1));
        SshAuthenticationApiError error = result.getParcelableExtra(SshAuthenticationApi.EXTRA_ERROR);
        assertNotNull(error);
        assertEquals(expectedError, error.getError());
    }

    private static List<String> sorted(String[] keyIds) {
        List<String> result = new ArrayList<>(Arrays.asList(keyIds));
        Collections.sort(result);
        return result;
    }

    private static String descriptionForKey(String[] descriptions, String[] keyIds, long keyId) {
        for (int i = 0; i < keyIds.length; i++) {
            if (keyIds[i].equals(String.valueOf(keyId))) {
                return descriptions[i];
            }
        }
        throw new AssertionError("key id not found: " + keyId);
    }

    private static void savePublicRing(VirtualCardTestKeys testKeys) throws Exception {
        KeyWritableRepository repository = KeyWritableRepository.create(context());
        SaveKeyringResult result = repository.savePublicKeyRing(testKeys.secretRing.extractPublicKeyRing(), null);
        assertTrue("saving public ring must succeed", result.success());
    }

    private static void saveSecretRing(UncachedKeyRing ring) throws Exception {
        KeyWritableRepository repository = KeyWritableRepository.create(context());
        SaveKeyringResult result = repository.saveSecretKeyRing(ring);
        assertTrue("saving secret ring must succeed", result.success());
    }

    private static Context context() {
        return RuntimeEnvironment.getApplication();
    }

    private void promote(VirtualCardTestKeys testKeys, VirtualOpenPgpCard card) throws Exception {
        promote(testKeys, card.getAid(), Arrays.asList(card.getAuthFingerprint()));
    }

    private void promote(VirtualCardTestKeys testKeys, byte[] cardAid, List<byte[]> fingerprints)
            throws Exception {
        KeyWritableRepository repository = KeyWritableRepository.create(context);
        PromoteKeyOperation operation = new PromoteKeyOperation(context, repository, null, null);
        PromoteKeyResult result = operation.execute(PromoteKeyringParcel.createPromoteKeyringParcel(
                testKeys.masterKeyId, cardAid, fingerprints), null);
        assertTrue("promoting virtual card must succeed", result.success());
    }

    private static VirtualOpenPgpCard buildCard(byte[] aid, PGPSecretKey authKey) throws Exception {
        return VirtualOpenPgpCard.builder()
                .withAid(aid)
                .withAuthKey(authKey, VirtualCardTestKeys.KEY_PASSPHRASE)
                .withUserId("Virtual Card " + String.valueOf(aid[aid.length - 1] & 0xff))
                .build();
    }

    private static void setField(Object target, String name, Object value) throws Exception {
        Field field = target.getClass().getDeclaredField(name);
        field.setAccessible(true);
        field.set(target, value);
    }
}
