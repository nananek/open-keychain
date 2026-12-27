package org.sufficientlysecure.keychain.remote;

import java.lang.reflect.Field;

import android.content.Intent;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.openintents.ssh.authentication.ISshAuthenticationService;
import org.openintents.ssh.authentication.SshAuthenticationApi;
import org.openintents.ssh.authentication.SshAuthenticationApiError;
import org.robolectric.Robolectric;
import org.robolectric.shadows.ShadowLog;
import org.sufficientlysecure.keychain.KeychainTestRunner;
import org.sufficientlysecure.keychain.daos.KeyRepository;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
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
        when(apiPermissionHelper.isAllowedOrReturnIntent(any(Intent.class))).thenReturn(null);
        when(apiPermissionHelper.getCurrentCallingPackage()).thenReturn("test.package");

        setField(service, "mKeyRepository", keyRepository);
        setField(service, "mApiPermissionHelper", apiPermissionHelper);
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
