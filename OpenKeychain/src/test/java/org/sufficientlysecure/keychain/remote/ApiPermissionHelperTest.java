package org.sufficientlysecure.keychain.remote;

import java.util.HashSet;

import android.content.Context;
import android.content.ContextWrapper;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.Signature;
import android.content.res.Resources;

import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.shadows.ShadowBinder;
import org.robolectric.shadows.ShadowPackageManager;
import org.sufficientlysecure.keychain.KeychainTestRunner;
import org.sufficientlysecure.keychain.daos.ApiAppDao;
import org.sufficientlysecure.keychain.remote.ApiPermissionHelper.PermissionResult;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.robolectric.Shadows.shadowOf;

@RunWith(KeychainTestRunner.class)
public class ApiPermissionHelperTest {
    private static final String PACKAGE_NAME = "test.package";
    private static final int PACKAGE_UID = 42;
    private static final byte[] PACKAGE_SIGNATURE = new byte[] { 1, 2, 3 };

    private Context context;
    private ApiAppDao apiAppDao;
    private ApiPermissionHelper apiPermissionHelper;
    private ShadowPackageManager shadowPackageManager;

    @Before
    public void setUp() {
        Context applicationContext = RuntimeEnvironment.getApplication();
        Resources resources = mock(Resources.class);
        when(resources.getString(org.sufficientlysecure.keychain.R.string.api_error_wrong_signature))
                .thenReturn("wrong signature");
        context = new ContextWrapper(applicationContext) {
            @Override
            public Resources getResources() {
                return resources;
            }
        };
        shadowPackageManager = shadowOf(context.getPackageManager());
        shadowPackageManager.setPackagesForUid(PACKAGE_UID, PACKAGE_NAME);
        PackageInfo packageInfo = new PackageInfo();
        packageInfo.packageName = PACKAGE_NAME;
        packageInfo.signatures = new Signature[] { new Signature(PACKAGE_SIGNATURE) };
        shadowPackageManager.addPackage(packageInfo);
        ShadowBinder.setCallingUid(PACKAGE_UID);

        apiAppDao = mock(ApiAppDao.class);
        apiPermissionHelper = new ApiPermissionHelper(context, apiAppDao);
    }

    @Test
    public void allowedRegisteredPackageReturnsAllowed() {
        when(apiAppDao.getApiAppCertificate(PACKAGE_NAME)).thenReturn(PACKAGE_SIGNATURE);

        PermissionResult result = apiPermissionHelper.checkPermission(new Intent());

        Assert.assertTrue(result.isAllowed());
        Assert.assertEquals(PermissionResult.Status.ALLOWED, result.getStatus());
        Assert.assertFalse(result.requiresUserInteraction());
        Assert.assertNull(result.getPendingIntent());
        Assert.assertNull(result.getErrorMessage());
    }

    @Test
    public void unregisteredPackageRequiresRegistrationWithPendingIntent() {
        when(apiAppDao.getApiAppCertificate(PACKAGE_NAME)).thenReturn(null);

        PermissionResult result = apiPermissionHelper.checkPermission(new Intent());

        Assert.assertFalse(result.isAllowed());
        Assert.assertEquals(PermissionResult.Status.REGISTRATION_REQUIRED, result.getStatus());
        Assert.assertTrue(result.requiresUserInteraction());
        Assert.assertNotNull(result.getPendingIntent());
        Assert.assertNull(result.getErrorMessage());
    }

    @Test
    public void wrongPackageCertificateReturnsWrongSignatureResult() {
        when(apiAppDao.getApiAppCertificate(PACKAGE_NAME)).thenReturn(new byte[] { 1, 2, 4 });

        PermissionResult result = apiPermissionHelper.checkPermission(new Intent());

        Assert.assertFalse(result.isAllowed());
        Assert.assertEquals(PermissionResult.Status.WRONG_SIGNATURE, result.getStatus());
        Assert.assertTrue(result.requiresUserInteraction());
        Assert.assertNotNull(result.getPendingIntent());
        Assert.assertNull(result.getErrorMessage());
    }

    @Test
    public void missingPackageInfoReturnsErrorResult() {
        String missingPackage = "missing.package";
        shadowPackageManager.setPackagesForUid(PACKAGE_UID, missingPackage);
        when(apiAppDao.getApiAppCertificate(missingPackage)).thenReturn(null);

        PermissionResult result = apiPermissionHelper.checkPermission(new Intent());

        Assert.assertFalse(result.isAllowed());
        Assert.assertEquals(PermissionResult.Status.ERROR, result.getStatus());
        Assert.assertFalse(result.requiresUserInteraction());
        Assert.assertNull(result.getPendingIntent());
        Assert.assertNotNull(result.getErrorMessage());
    }

    @Test
    public void getAllowedKeyIdsForCurrentCallerUsesDao() {
        HashSet<Long> allowedKeyIds = new HashSet<>();
        allowedKeyIds.add(0x1234L);
        when(apiAppDao.getAllowedKeyIdsForApp(PACKAGE_NAME)).thenReturn(allowedKeyIds);

        Assert.assertEquals(allowedKeyIds, apiPermissionHelper.getAllowedKeyIdsForCurrentCaller());
    }
}
