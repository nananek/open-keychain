package org.sufficientlysecure.keychain.daos;

import java.io.File;

import android.content.Context;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.junit.runner.RunWith;
import org.sufficientlysecure.keychain.KeychainTestRunner;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

@RunWith(KeychainTestRunner.class)
public class LocalKeyStorageTest {
    @Rule
    public TemporaryFolder temporaryFolder = new TemporaryFolder();

    @Test
    public void publicKeyStorageReadsWritesAndDeletesKeyFile() throws Exception {
        Context context = mock(Context.class);
        when(context.getFilesDir()).thenReturn(temporaryFolder.getRoot());
        LocalPublicKeyStorage storage = LocalPublicKeyStorage.getInstance(context);

        byte[] encoded = new byte[] { 1, 2, 3, 4 };
        long masterKeyId = 0x2AL;
        File keyFile = new File(temporaryFolder.getRoot(), "public_keys/0x000000000000002a.pub");

        assertNull(storage.readPublicKey(masterKeyId));
        storage.writePublicKey(masterKeyId, encoded);
        assertTrue(keyFile.exists());
        assertArrayEquals(encoded, storage.readPublicKey(masterKeyId));
        storage.deletePublicKey(masterKeyId);
        assertFalse(keyFile.exists());
    }

    @Test
    public void secretKeyStorageReadsWritesAndDeletesKeyFile() throws Exception {
        Context context = mock(Context.class);
        when(context.getFilesDir()).thenReturn(temporaryFolder.getRoot());
        LocalSecretKeyStorage storage = LocalSecretKeyStorage.getInstance(context);

        byte[] encoded = new byte[] { 5, 6, 7, 8 };
        long masterKeyId = 0x3BL;
        File keyFile = new File(temporaryFolder.getRoot(), "secret_keys/0x000000000000003b.sec");

        assertNull(storage.readSecretKey(masterKeyId));
        storage.writeSecretKey(masterKeyId, encoded);
        assertTrue(keyFile.exists());
        assertArrayEquals(encoded, storage.readSecretKey(masterKeyId));
        storage.deleteSecretKey(masterKeyId);
        assertFalse(keyFile.exists());
    }
}
