package org.sufficientlysecure.keychain.ui.util;

import java.util.Calendar;
import java.util.Date;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.sufficientlysecure.keychain.KeychainTestRunner;

import static org.junit.Assert.assertEquals;

@RunWith(KeychainTestRunner.class)
public class BackupFileHelperTest {
    @Test
    public void buildBackupFilenameUsesDateAndSecretExtension() {
        Calendar calendar = Calendar.getInstance();
        calendar.set(2026, Calendar.DECEMBER, 29, 12, 0, 0);
        calendar.set(Calendar.MILLISECOND, 0);
        Date date = calendar.getTime();

        assertEquals("backup_2026-12-29.pub.pgp", BackupFileHelper.buildBackupFilename(false, date));
        assertEquals("backup_2026-12-29.sec.pgp", BackupFileHelper.buildBackupFilename(true, date));
    }
}
