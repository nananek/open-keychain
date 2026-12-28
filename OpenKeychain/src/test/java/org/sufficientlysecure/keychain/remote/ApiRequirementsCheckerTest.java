package org.sufficientlysecure.keychain.remote;

import java.util.Collections;

import android.content.Intent;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RuntimeEnvironment;
import org.sufficientlysecure.keychain.KeychainTestRunner;
import org.sufficientlysecure.keychain.remote.ApiPermissionHelper.PermissionResult;
import org.sufficientlysecure.keychain.remote.ApiRequirementsChecker.Failure;
import org.sufficientlysecure.keychain.remote.ApiRequirementsChecker.Result;

import static org.mockito.Matchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@RunWith(KeychainTestRunner.class)
public class ApiRequirementsCheckerTest {
    private static final String API_VERSION_EXTRA = "api_version";
    private static final int INVALID_VERSION = -1;

    @Test
    public void nullIntentFailsWithMissingParameters() {
        Result result = ApiRequirementsChecker.checkDataAndApiVersion(
                null, API_VERSION_EXTRA, INVALID_VERSION, Collections.singletonList(1), "missing");

        Assert.assertFalse(result.isOk());
        Assert.assertEquals(Failure.MISSING_PARAMETERS, result.getFailure());
        Assert.assertEquals("missing", result.getMissingParametersMessage());
    }

    @Test
    public void unsupportedVersionFailsWithVersionDetails() {
        Intent data = new Intent();
        data.putExtra(API_VERSION_EXTRA, 99);

        Result result = ApiRequirementsChecker.checkDataAndApiVersion(
                data, API_VERSION_EXTRA, INVALID_VERSION, Collections.singletonList(1), "missing");

        Assert.assertFalse(result.isOk());
        Assert.assertEquals(Failure.INCOMPATIBLE_API_VERSION, result.getFailure());
        Assert.assertEquals(99, result.getUsedApiVersion());
        Assert.assertEquals(Collections.singletonList(1), result.getSupportedApiVersions());
    }

    @Test
    public void supportedVersionPassesDataCheck() {
        Intent data = new Intent();
        data.putExtra(API_VERSION_EXTRA, 1);

        Result result = ApiRequirementsChecker.checkDataAndApiVersion(
                data, API_VERSION_EXTRA, INVALID_VERSION, Collections.singletonList(1), "missing");

        Assert.assertTrue(result.isOk());
        Assert.assertNull(result.getFailure());
    }

    @Test
    public void permissionDeniedPropagatesPermissionResult() {
        ApiPermissionHelper permissionHelper = mock(ApiPermissionHelper.class);
        Intent data = new Intent();
        data.putExtra(API_VERSION_EXTRA, 1);
        PermissionResult permissionResult = PermissionResult.error("not allowed");
        when(permissionHelper.checkPermission(data)).thenReturn(permissionResult);

        Result result = ApiRequirementsChecker.check(
                data, API_VERSION_EXTRA, INVALID_VERSION, Collections.singletonList(1),
                "missing", permissionHelper, true);

        Assert.assertFalse(result.isOk());
        Assert.assertEquals(Failure.PERMISSION_DENIED, result.getFailure());
        Assert.assertSame(permissionResult, result.getPermissionResult());
    }

    @Test
    public void canSkipPermissionCheck() {
        ApiPermissionHelper permissionHelper = mock(ApiPermissionHelper.class);
        Intent data = new Intent();
        data.putExtra(API_VERSION_EXTRA, 1);

        Result result = ApiRequirementsChecker.check(
                data, API_VERSION_EXTRA, INVALID_VERSION, Collections.singletonList(1),
                "missing", permissionHelper, false);

        Assert.assertTrue(result.isOk());
        verify(permissionHelper, never()).checkPermission(any(Intent.class));
    }
}
