package org.sufficientlysecure.keychain.securitytoken;

import java.io.IOException;
import java.util.Arrays;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.sufficientlysecure.keychain.KeychainTestRunner;
import org.sufficientlysecure.keychain.daos.KeyRepository;
import org.sufficientlysecure.keychain.pgp.CanonicalizedSecretKey;
import org.sufficientlysecure.keychain.pgp.CanonicalizedSecretKey.SecretKeyType;
import org.sufficientlysecure.keychain.pgp.CanonicalizedSecretKeyRing;
import org.sufficientlysecure.keychain.util.IterableIterator;

import static org.junit.Assert.assertEquals;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

@RunWith(KeychainTestRunner.class)
public class SecurityTokenSubkeyMatcherTest {

    private static final long MASTER_KEY_ID = 0x1111111111111111L;
    private static final long OTHER_MASTER_KEY_ID = 0x2222222222222222L;
    private static final long TOKEN_A_SUBKEY_ID = 0xAAAAAAAAAAAAAAAAL;
    private static final long TOKEN_B_SUBKEY_ID = 0xBBBBBBBBBBBBBBBBL;

    private KeyRepository keyRepository;
    private CanonicalizedSecretKey tokenAKey;
    private CanonicalizedSecretKey tokenBKey;

    @Before
    public void setUp() throws Exception {
        keyRepository = mock(KeyRepository.class);
        CanonicalizedSecretKeyRing keyRing = mock(CanonicalizedSecretKeyRing.class);
        tokenAKey = mock(CanonicalizedSecretKey.class);
        tokenBKey = mock(CanonicalizedSecretKey.class);

        when(tokenAKey.getKeyId()).thenReturn(TOKEN_A_SUBKEY_ID);
        when(tokenBKey.getKeyId()).thenReturn(TOKEN_B_SUBKEY_ID);
        when(tokenAKey.canSign()).thenReturn(true);
        when(tokenAKey.canEncrypt()).thenReturn(true);
        when(tokenAKey.canAuthenticate()).thenReturn(true);
        when(tokenAKey.isValid()).thenReturn(true);
        when(tokenAKey.isSecure()).thenReturn(true);
        when(tokenBKey.canSign()).thenReturn(true);
        when(tokenBKey.canEncrypt()).thenReturn(true);
        when(tokenBKey.canAuthenticate()).thenReturn(true);
        when(tokenBKey.isValid()).thenReturn(true);
        when(tokenBKey.isSecure()).thenReturn(true);

        when(keyRing.secretKeyIterator()).thenReturn(
                new IterableIterator<>(Arrays.asList(tokenAKey, tokenBKey).iterator()));
        when(keyRepository.getCanonicalizedSecretKeyRing(MASTER_KEY_ID)).thenReturn(keyRing);
        when(keyRepository.getMasterKeyIdBySubkeyId(TOKEN_A_SUBKEY_ID)).thenReturn(MASTER_KEY_ID);
        when(keyRepository.getMasterKeyIdBySubkeyId(TOKEN_B_SUBKEY_ID)).thenReturn(MASTER_KEY_ID);
        when(keyRepository.getSecretKeyType(TOKEN_A_SUBKEY_ID)).thenReturn(SecretKeyType.DIVERT_TO_CARD);
        when(keyRepository.getSecretKeyType(TOKEN_B_SUBKEY_ID)).thenReturn(SecretKeyType.DIVERT_TO_CARD);
    }

    @Test
    public void acceptsDifferentDivertSubkeyOfSameMasterForAuth() throws Exception {
        long result = SecurityTokenSubkeyMatcher.resolveTokenSubkey(keyRepository,
                MASTER_KEY_ID, TOKEN_A_SUBKEY_ID, TOKEN_B_SUBKEY_ID,
                SecurityTokenSubkeyMatcher.Usage.AUTHENTICATE);

        assertEquals(TOKEN_B_SUBKEY_ID, result);
    }

    @Test(expected = IOException.class)
    public void rejectsSubkeyOfDifferentMaster() throws Exception {
        when(keyRepository.getMasterKeyIdBySubkeyId(TOKEN_B_SUBKEY_ID)).thenReturn(OTHER_MASTER_KEY_ID);

        SecurityTokenSubkeyMatcher.resolveTokenSubkey(keyRepository,
                MASTER_KEY_ID, TOKEN_A_SUBKEY_ID, TOKEN_B_SUBKEY_ID,
                SecurityTokenSubkeyMatcher.Usage.AUTHENTICATE);
    }

    @Test(expected = IOException.class)
    public void rejectsNonDivertSubkey() throws Exception {
        when(keyRepository.getSecretKeyType(TOKEN_B_SUBKEY_ID)).thenReturn(SecretKeyType.GNU_DUMMY);

        SecurityTokenSubkeyMatcher.resolveTokenSubkey(keyRepository,
                MASTER_KEY_ID, TOKEN_A_SUBKEY_ID, TOKEN_B_SUBKEY_ID,
                SecurityTokenSubkeyMatcher.Usage.AUTHENTICATE);
    }

    @Test(expected = IOException.class)
    public void rejectsSubkeyNotAllowedForRequestedUsage() throws Exception {
        when(tokenBKey.canAuthenticate()).thenReturn(false);

        SecurityTokenSubkeyMatcher.resolveTokenSubkey(keyRepository,
                MASTER_KEY_ID, TOKEN_A_SUBKEY_ID, TOKEN_B_SUBKEY_ID,
                SecurityTokenSubkeyMatcher.Usage.AUTHENTICATE);
    }

    @Test
    public void acceptsSubkeyForAnotherAllowedUsage() throws Exception {
        when(tokenBKey.canAuthenticate()).thenReturn(false);
        when(tokenBKey.canSign()).thenReturn(true);

        long result = SecurityTokenSubkeyMatcher.resolveTokenSubkey(keyRepository,
                MASTER_KEY_ID, TOKEN_A_SUBKEY_ID, TOKEN_B_SUBKEY_ID,
                SecurityTokenSubkeyMatcher.Usage.SIGN);

        assertEquals(TOKEN_B_SUBKEY_ID, result);
    }

    @Test(expected = IOException.class)
    public void rejectsRevokedTokenSubkey() throws Exception {
        when(tokenBKey.isRevoked()).thenReturn(true);

        SecurityTokenSubkeyMatcher.resolveTokenSubkey(keyRepository,
                MASTER_KEY_ID, TOKEN_A_SUBKEY_ID, TOKEN_B_SUBKEY_ID,
                SecurityTokenSubkeyMatcher.Usage.AUTHENTICATE);
    }

    @Test(expected = IOException.class)
    public void rejectsFutureDatedTokenSubkey() throws Exception {
        when(tokenBKey.isValid()).thenReturn(false);

        SecurityTokenSubkeyMatcher.resolveTokenSubkey(keyRepository,
                MASTER_KEY_ID, TOKEN_A_SUBKEY_ID, TOKEN_B_SUBKEY_ID,
                SecurityTokenSubkeyMatcher.Usage.AUTHENTICATE);
    }

    @Test(expected = IOException.class)
    public void rejectsInsecureTokenSubkey() throws Exception {
        when(tokenBKey.isSecure()).thenReturn(false);

        SecurityTokenSubkeyMatcher.resolveTokenSubkey(keyRepository,
                MASTER_KEY_ID, TOKEN_A_SUBKEY_ID, TOKEN_B_SUBKEY_ID,
                SecurityTokenSubkeyMatcher.Usage.AUTHENTICATE);
    }

    @Test(expected = IOException.class)
    public void rejectsDifferentSubkeyWhenMasterKeyIsRequired() throws Exception {
        SecurityTokenSubkeyMatcher.resolveTokenSubkey(keyRepository,
                MASTER_KEY_ID, MASTER_KEY_ID, TOKEN_B_SUBKEY_ID,
                SecurityTokenSubkeyMatcher.Usage.SIGN);
    }
}
