package org.openintents.ssh.authentication.request;

import android.content.Intent;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.openintents.ssh.authentication.SshAuthenticationApi;
import org.sufficientlysecure.keychain.KeychainTestRunner;

import static org.junit.Assert.assertEquals;

@RunWith(KeychainTestRunner.class)
public class KeyIdRequestTest {
    @Test
    public void publicKeyRequestKeepsActionAndGetterName() {
        PublicKeyRequest request = new PublicKeyRequest("test-key-id");

        assertEquals("test-key-id", request.getKeyID());
        Intent intent = request.toIntent();
        assertEquals(SshAuthenticationApi.ACTION_GET_PUBLIC_KEY, intent.getAction());
        assertEquals("test-key-id", intent.getStringExtra(SshAuthenticationApi.EXTRA_KEY_ID));
    }

    @Test
    public void sshPublicKeyRequestKeepsActionAndGetterName() {
        SshPublicKeyRequest request = new SshPublicKeyRequest("test-key-id");

        assertEquals("test-key-id", request.getKeyId());
        Intent intent = request.toIntent();
        assertEquals(SshAuthenticationApi.ACTION_GET_SSH_PUBLIC_KEY, intent.getAction());
        assertEquals("test-key-id", intent.getStringExtra(SshAuthenticationApi.EXTRA_KEY_ID));
    }
}
