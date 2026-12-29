package org.sufficientlysecure.keychain.remote;

import java.lang.reflect.Field;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.HashSet;

import android.app.PendingIntent;
import android.content.Intent;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.openintents.ssh.authentication.ISshAuthenticationService;
import org.openintents.ssh.authentication.SshAuthenticationApi;
import org.openintents.ssh.authentication.SshAuthenticationApiError;
import org.openintents.ssh.authentication.response.PublicKeyResponse;
import org.robolectric.Robolectric;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.shadows.ShadowLog;
import org.sufficientlysecure.keychain.KeychainTestRunner;
import org.sufficientlysecure.keychain.daos.KeyRepository;
import org.sufficientlysecure.keychain.model.UnifiedKeyInfo;
import org.sufficientlysecure.keychain.pgp.CanonicalizedPublicKey;
import org.sufficientlysecure.keychain.pgp.CanonicalizedPublicKeyRing;
import org.sufficientlysecure.keychain.pgp.CanonicalizedSecretKey;
import org.sufficientlysecure.keychain.pgp.CanonicalizedSecretKey.SecretKeyType;
import org.sufficientlysecure.keychain.pgp.CanonicalizedSecretKeyRing;
import org.sufficientlysecure.keychain.util.IterableIterator;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.mockito.Matchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

@RunWith(KeychainTestRunner.class)
public class SshAuthenticationServiceTest {

    private SshAuthenticationService service;
    private KeyRepository keyRepository;
    private ApiPermissionHelper apiPermissionHelper;

    @Before
    public void setUp() throws Exception {
        ShadowLog.stream = System.out;

        service = Robolectric.buildService(SshAuthenticationService.class).create().get();
        keyRepository = mock(KeyRepository.class);
        apiPermissionHelper = mock(ApiPermissionHelper.class);
        when(apiPermissionHelper.checkPermission(any(Intent.class)))
                .thenReturn(ApiPermissionHelper.PermissionResult.allowed());
        when(apiPermissionHelper.getAllowedKeyIdsForCurrentCaller()).thenReturn(new HashSet<>());
        when(apiPermissionHelper.getCurrentCallingPackage()).thenReturn("test.package");

        setField(service, "mKeyRepository", keyRepository);
        setField(service, "mApiPermissionHelper", apiPermissionHelper);
    }

    @Test
    public void permissionDeniedWithRegistrationRequiredReturnsSshPendingIntent() throws Exception {
        PendingIntent pendingIntent = PendingIntent.getActivity(
                RuntimeEnvironment.getApplication(), 0, new Intent(), PendingIntent.FLAG_IMMUTABLE);
        when(apiPermissionHelper.checkPermission(any(Intent.class)))
                .thenReturn(ApiPermissionHelper.PermissionResult.registrationRequired(pendingIntent));

        Intent request = new Intent(SshAuthenticationApi.ACTION_SELECT_KEY);
        request.putExtra(SshAuthenticationApi.EXTRA_API_VERSION, SshAuthenticationApi.API_VERSION);
        request.putExtra(SshAuthenticationApi.EXTRA_KEY_ID, String.valueOf(1L));

        Intent result = execute(request);

        assertEquals(SshAuthenticationApi.RESULT_CODE_USER_INTERACTION_REQUIRED,
                result.getIntExtra(SshAuthenticationApi.EXTRA_RESULT_CODE, -1));
        PendingIntent returnedPendingIntent =
                result.getParcelableExtra(SshAuthenticationApi.EXTRA_PENDING_INTENT);
        assertNotNull(returnedPendingIntent);
        assertEquals(pendingIntent, returnedPendingIntent);
        assertNull(result.getParcelableExtra(SshAuthenticationApi.EXTRA_ERROR));
    }

    @Test
    public void permissionDeniedWithWrongSignatureReturnsSshPendingIntent() throws Exception {
        PendingIntent pendingIntent = PendingIntent.getActivity(
                RuntimeEnvironment.getApplication(), 0, new Intent(), PendingIntent.FLAG_IMMUTABLE);
        when(apiPermissionHelper.checkPermission(any(Intent.class)))
                .thenReturn(ApiPermissionHelper.PermissionResult.wrongSignature(pendingIntent));

        Intent request = new Intent(SshAuthenticationApi.ACTION_GET_SSH_PUBLIC_KEY);
        request.putExtra(SshAuthenticationApi.EXTRA_API_VERSION, SshAuthenticationApi.API_VERSION);

        Intent result = execute(request);

        assertEquals(SshAuthenticationApi.RESULT_CODE_USER_INTERACTION_REQUIRED,
                result.getIntExtra(SshAuthenticationApi.EXTRA_RESULT_CODE, -1));
        assertNotNull(result.getParcelableExtra(SshAuthenticationApi.EXTRA_PENDING_INTENT));
        assertNull(result.getParcelableExtra(SshAuthenticationApi.EXTRA_ERROR));
    }

    @Test
    public void permissionDeniedWithErrorReturnsSshAuthenticationApiError() throws Exception {
        when(apiPermissionHelper.checkPermission(any(Intent.class)))
                .thenReturn(ApiPermissionHelper.PermissionResult.error("package unavailable"));

        Intent request = new Intent(SshAuthenticationApi.ACTION_SELECT_KEY);
        request.putExtra(SshAuthenticationApi.EXTRA_API_VERSION, SshAuthenticationApi.API_VERSION);

        Intent result = execute(request);

        assertEquals(SshAuthenticationApi.RESULT_CODE_ERROR,
                result.getIntExtra(SshAuthenticationApi.EXTRA_RESULT_CODE, -1));
        Object error = result.getParcelableExtra(SshAuthenticationApi.EXTRA_ERROR);
        assertTrue(error instanceof SshAuthenticationApiError);
        SshAuthenticationApiError sshError = (SshAuthenticationApiError) error;
        assertEquals(SshAuthenticationApiError.GENERIC_ERROR, sshError.getError());
        assertEquals("package unavailable", sshError.getMessage());
    }

    @Test
    public void incompatibleApiVersionReturnsSshError() throws Exception {
        Intent request = new Intent(SshAuthenticationApi.ACTION_SELECT_KEY);
        request.putExtra(SshAuthenticationApi.EXTRA_API_VERSION, 999);

        Intent result = execute(request);

        assertEquals(SshAuthenticationApi.RESULT_CODE_ERROR,
                result.getIntExtra(SshAuthenticationApi.EXTRA_RESULT_CODE, -1));
        Object error = result.getParcelableExtra(SshAuthenticationApi.EXTRA_ERROR);
        assertTrue(error instanceof SshAuthenticationApiError);
        SshAuthenticationApiError sshError = (SshAuthenticationApiError) error;
        assertEquals(SshAuthenticationApiError.INCOMPATIBLE_API_VERSIONS, sshError.getError());
        assertTrue(sshError.getMessage().contains("used : 999"));
        assertTrue(sshError.getMessage().contains("supported : [1]"));
    }

    @Test
    public void selectKeyWithUnknownKeyIdReturnsNoSuchKeyError() throws Exception {
        long unknownKeyId = 0x1234567890ABCDEFL;
        when(keyRepository.getUnifiedKeyInfo(unknownKeyId)).thenReturn(null);

        Intent request = new Intent(SshAuthenticationApi.ACTION_SELECT_KEY);
        request.putExtra(SshAuthenticationApi.EXTRA_API_VERSION, SshAuthenticationApi.API_VERSION);
        request.putExtra(SshAuthenticationApi.EXTRA_KEY_ID, String.valueOf(unknownKeyId));

        Intent result = execute(request);

        assertEquals(SshAuthenticationApi.RESULT_CODE_ERROR,
                result.getIntExtra(SshAuthenticationApi.EXTRA_RESULT_CODE, -1));
        SshAuthenticationApiError error = result.getParcelableExtra(SshAuthenticationApi.EXTRA_ERROR);
        assertNotNull(error);
        assertEquals(SshAuthenticationApiError.NO_SUCH_KEY, error.getError());
    }

    @Test
    public void selectKeyWithMalformedKeyIdRequestsUserInteraction() throws Exception {
        Intent request = new Intent(SshAuthenticationApi.ACTION_SELECT_KEY);
        request.putExtra(SshAuthenticationApi.EXTRA_API_VERSION, SshAuthenticationApi.API_VERSION);
        request.putExtra(SshAuthenticationApi.EXTRA_KEY_ID, "not-a-key-id");

        Intent result = execute(request);

        assertEquals(SshAuthenticationApi.RESULT_CODE_USER_INTERACTION_REQUIRED,
                result.getIntExtra(SshAuthenticationApi.EXTRA_RESULT_CODE, -1));
        assertNotNull(result.getParcelableExtra(SshAuthenticationApi.EXTRA_PENDING_INTENT));
    }

    @Test
    public void selectKeyWithAuthenticationSubkeyIdReturnsThatSubkey() throws Exception {
        long masterKeyId = 0x1111111111111111L;
        long authSubKeyId = 0xAAAAAAAAAAAAAAAAL;
        CanonicalizedPublicKeyRing publicKeyRing = mock(CanonicalizedPublicKeyRing.class);
        CanonicalizedPublicKey authSubKey = mock(CanonicalizedPublicKey.class);
        UnifiedKeyInfo unifiedKeyInfo = mock(UnifiedKeyInfo.class);
        when(keyRepository.getMasterKeyIdBySubkeyId(authSubKeyId)).thenReturn(masterKeyId);
        when(keyRepository.getCanonicalizedPublicKeyRing(masterKeyId)).thenReturn(publicKeyRing);
        when(publicKeyRing.getPublicKey(authSubKeyId)).thenReturn(authSubKey);
        when(authSubKey.canAuthenticate()).thenReturn(true);
        when(authSubKey.isValid()).thenReturn(true);
        when(authSubKey.isSecure()).thenReturn(true);
        when(keyRepository.getUnifiedKeyInfo(masterKeyId)).thenReturn(unifiedKeyInfo);
        when(unifiedKeyInfo.user_id()).thenReturn("Test User");

        Intent request = new Intent(SshAuthenticationApi.ACTION_SELECT_KEY);
        request.putExtra(SshAuthenticationApi.EXTRA_API_VERSION, SshAuthenticationApi.API_VERSION);
        request.putExtra(SshAuthenticationApi.EXTRA_KEY_ID, String.valueOf(authSubKeyId));

        Intent result = execute(request);

        assertEquals(SshAuthenticationApi.RESULT_CODE_SUCCESS,
                result.getIntExtra(SshAuthenticationApi.EXTRA_RESULT_CODE, -1));
        assertEquals(String.valueOf(authSubKeyId),
                result.getStringExtra(SshAuthenticationApi.EXTRA_KEY_ID));
        assertEquals("Test User (" + Long.toHexString(authSubKeyId) + ")",
                result.getStringExtra(SshAuthenticationApi.EXTRA_KEY_DESCRIPTION));
    }

    @Test
    public void selectKeyWithNonAuthenticationSubkeyReturnsNoAuthKeyError() throws Exception {
        long masterKeyId = 0x1111111111111111L;
        long subKeyId = 0xBBBBBBBBBBBBBBBBL;
        CanonicalizedPublicKeyRing publicKeyRing = mock(CanonicalizedPublicKeyRing.class);
        CanonicalizedPublicKey subKey = mock(CanonicalizedPublicKey.class);
        when(keyRepository.getMasterKeyIdBySubkeyId(subKeyId)).thenReturn(masterKeyId);
        when(keyRepository.getCanonicalizedPublicKeyRing(masterKeyId)).thenReturn(publicKeyRing);
        when(publicKeyRing.getPublicKey(subKeyId)).thenReturn(subKey);
        when(subKey.canAuthenticate()).thenReturn(false);

        Intent request = new Intent(SshAuthenticationApi.ACTION_SELECT_KEY);
        request.putExtra(SshAuthenticationApi.EXTRA_API_VERSION, SshAuthenticationApi.API_VERSION);
        request.putExtra(SshAuthenticationApi.EXTRA_KEY_ID, String.valueOf(subKeyId));

        Intent result = execute(request);

        assertEquals(SshAuthenticationApi.RESULT_CODE_ERROR,
                result.getIntExtra(SshAuthenticationApi.EXTRA_RESULT_CODE, -1));
        SshAuthenticationApiError error = result.getParcelableExtra(SshAuthenticationApi.EXTRA_ERROR);
        assertNotNull(error);
        assertEquals(SshAuthenticationApiError.NO_AUTH_KEY, error.getError());
    }

    @Test
    public void getPublicKeyWithAuthenticationSubkeyIdUsesThatSubkey() throws Exception {
        long masterKeyId = 0x1111111111111111L;
        long authSubKeyId = 0xAAAAAAAAAAAAAAAAL;
        CanonicalizedPublicKeyRing publicKeyRing = mock(CanonicalizedPublicKeyRing.class);
        CanonicalizedPublicKey authSubKey = mock(CanonicalizedPublicKey.class);
        PublicKey jcaPublicKey = mock(PublicKey.class);
        when(keyRepository.getMasterKeyIdBySubkeyId(authSubKeyId)).thenReturn(masterKeyId);
        when(keyRepository.getCanonicalizedPublicKeyRing(masterKeyId)).thenReturn(publicKeyRing);
        when(publicKeyRing.getPublicKey(authSubKeyId)).thenReturn(authSubKey);
        when(authSubKey.canAuthenticate()).thenReturn(true);
        when(authSubKey.isValid()).thenReturn(true);
        when(authSubKey.isSecure()).thenReturn(true);
        when(authSubKey.getJcaPublicKey()).thenReturn(jcaPublicKey);
        when(jcaPublicKey.getEncoded()).thenReturn(new byte[] { 1, 2, 3 });
        when(jcaPublicKey.getAlgorithm()).thenReturn("RSA");

        Intent request = new Intent(SshAuthenticationApi.ACTION_GET_PUBLIC_KEY);
        request.putExtra(SshAuthenticationApi.EXTRA_API_VERSION, SshAuthenticationApi.API_VERSION);
        request.putExtra(SshAuthenticationApi.EXTRA_KEY_ID, String.valueOf(authSubKeyId));

        Intent result = execute(request);

        assertEquals(SshAuthenticationApi.RESULT_CODE_SUCCESS,
                result.getIntExtra(SshAuthenticationApi.EXTRA_RESULT_CODE, -1));
        PublicKeyResponse response = new PublicKeyResponse(result);
        assertEquals(SshAuthenticationApi.RSA, response.getKeyAlgorithm());
        assertEquals(3, response.getEncodedPublicKey().length);
    }

    @Test
    public void getPublicKeyWithNonAuthenticationSubkeyReturnsNoAuthKeyError() throws Exception {
        long masterKeyId = 0x1111111111111111L;
        long subKeyId = 0xBBBBBBBBBBBBBBBBL;
        CanonicalizedPublicKeyRing publicKeyRing = mock(CanonicalizedPublicKeyRing.class);
        CanonicalizedPublicKey subKey = mock(CanonicalizedPublicKey.class);
        when(keyRepository.getMasterKeyIdBySubkeyId(subKeyId)).thenReturn(masterKeyId);
        when(keyRepository.getCanonicalizedPublicKeyRing(masterKeyId)).thenReturn(publicKeyRing);
        when(publicKeyRing.getPublicKey(subKeyId)).thenReturn(subKey);
        when(subKey.canAuthenticate()).thenReturn(false);

        Intent request = new Intent(SshAuthenticationApi.ACTION_GET_PUBLIC_KEY);
        request.putExtra(SshAuthenticationApi.EXTRA_API_VERSION, SshAuthenticationApi.API_VERSION);
        request.putExtra(SshAuthenticationApi.EXTRA_KEY_ID, String.valueOf(subKeyId));

        Intent result = execute(request);

        assertEquals(SshAuthenticationApi.RESULT_CODE_ERROR,
                result.getIntExtra(SshAuthenticationApi.EXTRA_RESULT_CODE, -1));
        SshAuthenticationApiError error = result.getParcelableExtra(SshAuthenticationApi.EXTRA_ERROR);
        assertNotNull(error);
        assertEquals(SshAuthenticationApiError.NO_AUTH_KEY, error.getError());
    }

    @Test
    public void getPublicKeyWithFutureDatedAuthenticationSubkeyReturnsNoAuthKeyError() throws Exception {
        long masterKeyId = 0x1111111111111111L;
        long authSubKeyId = 0xAAAAAAAAAAAAAAAAL;
        CanonicalizedPublicKeyRing publicKeyRing = mock(CanonicalizedPublicKeyRing.class);
        CanonicalizedPublicKey authSubKey = mock(CanonicalizedPublicKey.class);
        when(keyRepository.getMasterKeyIdBySubkeyId(authSubKeyId)).thenReturn(masterKeyId);
        when(keyRepository.getCanonicalizedPublicKeyRing(masterKeyId)).thenReturn(publicKeyRing);
        when(publicKeyRing.getPublicKey(authSubKeyId)).thenReturn(authSubKey);
        when(authSubKey.canAuthenticate()).thenReturn(true);
        when(authSubKey.isValid()).thenReturn(false);
        when(authSubKey.isSecure()).thenReturn(true);

        Intent request = new Intent(SshAuthenticationApi.ACTION_GET_PUBLIC_KEY);
        request.putExtra(SshAuthenticationApi.EXTRA_API_VERSION, SshAuthenticationApi.API_VERSION);
        request.putExtra(SshAuthenticationApi.EXTRA_KEY_ID, String.valueOf(authSubKeyId));

        Intent result = execute(request);

        assertEquals(SshAuthenticationApi.RESULT_CODE_ERROR,
                result.getIntExtra(SshAuthenticationApi.EXTRA_RESULT_CODE, -1));
        SshAuthenticationApiError error = result.getParcelableExtra(SshAuthenticationApi.EXTRA_ERROR);
        assertNotNull(error);
        assertEquals(SshAuthenticationApiError.NO_AUTH_KEY, error.getError());
    }

    @Test
    public void getPublicKeyWithInsecureAuthenticationSubkeyReturnsNoAuthKeyError() throws Exception {
        long masterKeyId = 0x1111111111111111L;
        long authSubKeyId = 0xAAAAAAAAAAAAAAAAL;
        CanonicalizedPublicKeyRing publicKeyRing = mock(CanonicalizedPublicKeyRing.class);
        CanonicalizedPublicKey authSubKey = mock(CanonicalizedPublicKey.class);
        when(keyRepository.getMasterKeyIdBySubkeyId(authSubKeyId)).thenReturn(masterKeyId);
        when(keyRepository.getCanonicalizedPublicKeyRing(masterKeyId)).thenReturn(publicKeyRing);
        when(publicKeyRing.getPublicKey(authSubKeyId)).thenReturn(authSubKey);
        when(authSubKey.canAuthenticate()).thenReturn(true);
        when(authSubKey.isValid()).thenReturn(true);
        when(authSubKey.isSecure()).thenReturn(false);

        Intent request = new Intent(SshAuthenticationApi.ACTION_GET_PUBLIC_KEY);
        request.putExtra(SshAuthenticationApi.EXTRA_API_VERSION, SshAuthenticationApi.API_VERSION);
        request.putExtra(SshAuthenticationApi.EXTRA_KEY_ID, String.valueOf(authSubKeyId));

        Intent result = execute(request);

        assertEquals(SshAuthenticationApi.RESULT_CODE_ERROR,
                result.getIntExtra(SshAuthenticationApi.EXTRA_RESULT_CODE, -1));
        SshAuthenticationApiError error = result.getParcelableExtra(SshAuthenticationApi.EXTRA_ERROR);
        assertNotNull(error);
        assertEquals(SshAuthenticationApiError.NO_AUTH_KEY, error.getError());
    }

    @Test
    public void signWithExplicitAuthSubkeyMissingFromSecretRingReturnsError() throws Exception {
        long masterKeyId = 0x1111111111111111L;
        long authSubKeyId = 0xAAAAAAAAAAAAAAAAL;
        CanonicalizedPublicKeyRing publicKeyRing = mock(CanonicalizedPublicKeyRing.class);
        CanonicalizedPublicKey authSubKey = mock(CanonicalizedPublicKey.class);
        CanonicalizedSecretKeyRing secretKeyRing = mock(CanonicalizedSecretKeyRing.class);
        when(keyRepository.getMasterKeyIdBySubkeyId(authSubKeyId)).thenReturn(masterKeyId);
        when(keyRepository.getCanonicalizedPublicKeyRing(masterKeyId)).thenReturn(publicKeyRing);
        when(keyRepository.getCanonicalizedSecretKeyRing(masterKeyId)).thenReturn(secretKeyRing);
        when(publicKeyRing.getPublicKey(authSubKeyId)).thenReturn(authSubKey);
        when(secretKeyRing.getSecretKey(authSubKeyId)).thenReturn(null);
        when(authSubKey.canAuthenticate()).thenReturn(true);
        when(authSubKey.isValid()).thenReturn(true);
        when(authSubKey.isSecure()).thenReturn(true);

        Intent request = new Intent(SshAuthenticationApi.ACTION_SIGN);
        request.putExtra(SshAuthenticationApi.EXTRA_API_VERSION, SshAuthenticationApi.API_VERSION);
        request.putExtra(SshAuthenticationApi.EXTRA_KEY_ID, String.valueOf(authSubKeyId));
        request.putExtra(SshAuthenticationApi.EXTRA_CHALLENGE, new byte[] { 1, 2, 3, 4 });
        request.putExtra(SshAuthenticationApi.EXTRA_HASH_ALGORITHM, SshAuthenticationApi.SHA256);

        Intent result = execute(request);

        assertEquals(SshAuthenticationApi.RESULT_CODE_ERROR,
                result.getIntExtra(SshAuthenticationApi.EXTRA_RESULT_CODE, -1));
        SshAuthenticationApiError error = result.getParcelableExtra(SshAuthenticationApi.EXTRA_ERROR);
        assertNotNull(error);
        assertEquals(SshAuthenticationApiError.NO_AUTH_KEY, error.getError());
    }

    @Test
    public void signingResponseIncludesSigningAuthSubKeyIdAndTokenSerial() {
        long signingAuthSubKeyId = 0x1234567890ABCDEFL;
        byte[] sshSignature = new byte[] { 1, 2, 3 };

        Intent result = SshAuthenticationService.createSigningResponseIntent(
                sshSignature, signingAuthSubKeyId, "36870798");

        assertArrayEquals(sshSignature, result.getByteArrayExtra(SshAuthenticationApi.EXTRA_SIGNATURE));
        assertEquals(String.valueOf(signingAuthSubKeyId),
                result.getStringExtra(SshAuthenticationApi.EXTRA_SIGNING_KEY_ID));
        assertEquals("36870798", result.getStringExtra(SshAuthenticationApi.EXTRA_TOKEN_SERIAL));
    }

    @Test
    public void signingResponseOmitsTokenSerialWhenUnknown() {
        Intent result = SshAuthenticationService.createSigningResponseIntent(
                new byte[] { 1 }, 0x1234L, null);

        assertEquals("4660", result.getStringExtra(SshAuthenticationApi.EXTRA_SIGNING_KEY_ID));
        assertNull(result.getStringExtra(SshAuthenticationApi.EXTRA_TOKEN_SERIAL));
    }

    @Test
    public void getAuthKeysExcludesUnusableAuthSubkeys() throws Exception {
        long masterKeyId = 0x1111111111111111L;
        long usableKeyId = 0x1000000000000001L;

        CanonicalizedPublicKeyRing publicKeyRing = mock(CanonicalizedPublicKeyRing.class);
        CanonicalizedPublicKey masterKey = mock(CanonicalizedPublicKey.class);
        CanonicalizedPublicKey usableKey = mock(CanonicalizedPublicKey.class);
        CanonicalizedPublicKey revokedKey = mock(CanonicalizedPublicKey.class);
        CanonicalizedPublicKey expiredKey = mock(CanonicalizedPublicKey.class);
        CanonicalizedPublicKey insecureKey = mock(CanonicalizedPublicKey.class);
        CanonicalizedPublicKey nonAuthKey = mock(CanonicalizedPublicKey.class);
        CanonicalizedPublicKey dummyKey = mock(CanonicalizedPublicKey.class);
        CanonicalizedSecretKeyRing secretKeyRing = mock(CanonicalizedSecretKeyRing.class);
        CanonicalizedSecretKey usableSecretKey = mock(CanonicalizedSecretKey.class);
        CanonicalizedSecretKey dummySecretKey = mock(CanonicalizedSecretKey.class);
        UnifiedKeyInfo unifiedKeyInfo = mock(UnifiedKeyInfo.class);
        long dummyKeyId = 0x1000000000000002L;

        when(masterKey.isMasterKey()).thenReturn(true);
        when(usableKey.getKeyId()).thenReturn(usableKeyId);
        when(usableKey.canAuthenticate()).thenReturn(true);
        when(usableKey.isValid()).thenReturn(true);
        when(usableKey.isSecure()).thenReturn(true);
        when(dummyKey.getKeyId()).thenReturn(dummyKeyId);
        when(dummyKey.canAuthenticate()).thenReturn(true);
        when(dummyKey.isValid()).thenReturn(true);
        when(dummyKey.isSecure()).thenReturn(true);
        when(revokedKey.canAuthenticate()).thenReturn(true);
        when(revokedKey.isRevoked()).thenReturn(true);
        when(expiredKey.canAuthenticate()).thenReturn(true);
        when(expiredKey.isExpired()).thenReturn(true);
        when(insecureKey.canAuthenticate()).thenReturn(true);
        when(insecureKey.isValid()).thenReturn(true);
        when(insecureKey.isSecure()).thenReturn(false);
        when(nonAuthKey.canAuthenticate()).thenReturn(false);

        when(publicKeyRing.publicKeyIterator()).thenReturn(new IterableIterator<>(Arrays.asList(
                masterKey, usableKey, dummyKey, revokedKey, expiredKey, insecureKey, nonAuthKey).iterator()));
        when(keyRepository.getMasterKeyIdBySubkeyId(masterKeyId)).thenReturn(masterKeyId);
        when(keyRepository.getCanonicalizedPublicKeyRing(masterKeyId)).thenReturn(publicKeyRing);
        when(keyRepository.getCanonicalizedSecretKeyRing(masterKeyId)).thenReturn(secretKeyRing);
        when(secretKeyRing.getSecretKey(usableKeyId)).thenReturn(usableSecretKey);
        when(secretKeyRing.getSecretKey(dummyKeyId)).thenReturn(dummySecretKey);
        when(keyRepository.getSecretKeyType(usableKeyId)).thenReturn(SecretKeyType.PASSPHRASE);
        when(keyRepository.getSecretKeyType(dummyKeyId)).thenReturn(SecretKeyType.GNU_DUMMY);
        when(keyRepository.getEffectiveAuthenticationKeyId(masterKeyId)).thenReturn(usableKeyId);
        when(keyRepository.getUnifiedKeyInfo(masterKeyId)).thenReturn(unifiedKeyInfo);
        when(unifiedKeyInfo.user_id()).thenReturn("Test User");

        Intent request = new Intent(SshAuthenticationApi.ACTION_GET_AUTH_KEYS);
        request.putExtra(SshAuthenticationApi.EXTRA_API_VERSION, SshAuthenticationApi.API_VERSION);
        request.putExtra(SshAuthenticationApi.EXTRA_KEY_ID, String.valueOf(masterKeyId));

        Intent result = execute(request);

        assertEquals(SshAuthenticationApi.RESULT_CODE_SUCCESS,
                result.getIntExtra(SshAuthenticationApi.EXTRA_RESULT_CODE, -1));
        assertArrayEquals(new String[] { String.valueOf(usableKeyId) },
                result.getStringArrayExtra(SshAuthenticationApi.EXTRA_KEY_IDS));
        assertArrayEquals(new String[] { "Test User (" + Long.toHexString(usableKeyId) + ")" },
                result.getStringArrayExtra(SshAuthenticationApi.EXTRA_KEY_DESCRIPTIONS));
    }

    private Intent execute(Intent request) throws Exception {
        ISshAuthenticationService binder = (ISshAuthenticationService) service.onBind(request);
        return binder.execute(request);
    }

    private static void setField(Object target, String name, Object value) throws Exception {
        Field field = target.getClass().getDeclaredField(name);
        field.setAccessible(true);
        field.set(target, value);
    }
}
