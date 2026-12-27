package org.sufficientlysecure.keychain.util;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.sufficientlysecure.keychain.KeychainTestRunner;
import org.sufficientlysecure.keychain.pgp.PgpSignEncryptData;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;

@RunWith(KeychainTestRunner.class)
public class PassphraseTest {

    @Test
    public void toStringNeverRevealsPassphrase() {
        String secret = "correct horse battery staple";
        Passphrase passphrase = new Passphrase(secret);

        assertEquals("Passphrase: hidden", passphrase.toString());
        assertFalse(passphrase.toString().contains(secret));
    }

    @Test
    public void signEncryptDataToStringDoesNotRevealSymmetricPassphrase() {
        String secret = "1018-5452-1972-0624-7325-1126-8153-1997-1535";
        PgpSignEncryptData data = PgpSignEncryptData.builder()
                .setSymmetricPassphrase(new Passphrase(secret))
                .build();

        assertFalse(data.toString().contains(secret));
    }
}
