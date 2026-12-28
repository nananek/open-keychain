package org.sufficientlysecure.keychain.remote;

import java.lang.reflect.Field;
import java.lang.reflect.Method;

import android.app.PendingIntent;
import android.content.Intent;

import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.openintents.openpgp.OpenPgpError;
import org.openintents.openpgp.util.OpenPgpApi;
import org.robolectric.Robolectric;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.shadows.ShadowLog;
import org.sufficientlysecure.keychain.KeychainTestRunner;
import org.sufficientlysecure.keychain.remote.ApiPermissionHelper.PermissionResult;

import static org.mockito.Matchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@RunWith(KeychainTestRunner.class)
public class OpenPgpServiceRequirementsTest {
    private OpenPgpService service;
    private ApiPermissionHelper apiPermissionHelper;

    @Before
    public void setUp() throws Exception {
        ShadowLog.stream = System.out;
        service = Robolectric.buildService(OpenPgpService.class).create().get();
        apiPermissionHelper = mock(ApiPermissionHelper.class);
        setField(service, "mApiPermissionHelper", apiPermissionHelper);
    }

    @Test
    public void getSignKeyIdActionStillBypassesPermissionCheck() throws Exception {
        Intent request = new Intent(OpenPgpApi.ACTION_GET_SIGN_KEY_ID);
        request.putExtra(OpenPgpApi.EXTRA_API_VERSION, OpenPgpApi.API_VERSION);

        Intent result = checkRequirements(request);

        Assert.assertNull(result);
        verify(apiPermissionHelper, never()).checkPermission(any(Intent.class));
    }

    @Test
    public void permissionDeniedReturnsOpenPgpPendingIntentResponse() throws Exception {
        PendingIntent pendingIntent = PendingIntent.getActivity(
                RuntimeEnvironment.getApplication(), 0, new Intent(), PendingIntent.FLAG_IMMUTABLE);
        when(apiPermissionHelper.checkPermission(any(Intent.class)))
                .thenReturn(PermissionResult.registrationRequired(pendingIntent));
        Intent request = new Intent(OpenPgpApi.ACTION_GET_KEY);
        request.putExtra(OpenPgpApi.EXTRA_API_VERSION, OpenPgpApi.API_VERSION);

        Intent result = checkRequirements(request);

        Assert.assertNotNull(result);
        Assert.assertEquals(OpenPgpApi.RESULT_CODE_USER_INTERACTION_REQUIRED,
                result.getIntExtra(OpenPgpApi.RESULT_CODE, -1));
        Assert.assertNotNull(result.getParcelableExtra(OpenPgpApi.RESULT_INTENT));
        Assert.assertNull(result.getParcelableExtra(OpenPgpApi.RESULT_ERROR));
    }

    @Test
    public void permissionDeniedWithErrorReturnsOpenPgpError() throws Exception {
        when(apiPermissionHelper.checkPermission(any(Intent.class)))
                .thenReturn(PermissionResult.error("package unavailable"));
        Intent request = new Intent(OpenPgpApi.ACTION_GET_KEY);
        request.putExtra(OpenPgpApi.EXTRA_API_VERSION, OpenPgpApi.API_VERSION);

        Intent result = checkRequirements(request);

        Assert.assertNotNull(result);
        Assert.assertEquals(OpenPgpApi.RESULT_CODE_ERROR,
                result.getIntExtra(OpenPgpApi.RESULT_CODE, -1));
        OpenPgpError error = result.getParcelableExtra(OpenPgpApi.RESULT_ERROR);
        Assert.assertNotNull(error);
        Assert.assertEquals(OpenPgpError.GENERIC_ERROR, error.getErrorId());
        Assert.assertEquals("package unavailable", error.getMessage());
    }

    @Test
    public void incompatibleApiVersionReturnsOpenPgpError() throws Exception {
        Intent request = new Intent(OpenPgpApi.ACTION_GET_KEY);
        request.putExtra(OpenPgpApi.EXTRA_API_VERSION, 999);

        Intent result = checkRequirements(request);

        Assert.assertNotNull(result);
        Assert.assertEquals(OpenPgpApi.RESULT_CODE_ERROR,
                result.getIntExtra(OpenPgpApi.RESULT_CODE, -1));
        OpenPgpError error = result.getParcelableExtra(OpenPgpApi.RESULT_ERROR);
        Assert.assertNotNull(error);
        Assert.assertEquals(OpenPgpError.INCOMPATIBLE_API_VERSIONS, error.getErrorId());
        Assert.assertTrue(error.getMessage().contains("used API version: 999"));
    }

    private Intent checkRequirements(Intent request) throws Exception {
        Method method = OpenPgpService.class.getDeclaredMethod("checkRequirements", Intent.class);
        method.setAccessible(true);
        return (Intent) method.invoke(service, request);
    }

    private static void setField(Object target, String name, Object value) throws Exception {
        Field field = target.getClass().getDeclaredField(name);
        field.setAccessible(true);
        field.set(target, value);
    }
}
