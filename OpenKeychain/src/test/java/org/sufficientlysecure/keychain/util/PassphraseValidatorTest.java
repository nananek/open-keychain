package org.sufficientlysecure.keychain.util;

import org.junit.Test;
import org.sufficientlysecure.keychain.util.PassphraseValidator.Result;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class PassphraseValidatorTest {

    @Test
    public void matchesComparesRepeatedPassphrase() {
        assertTrue(PassphraseValidator.matches("secret".toCharArray(), "secret".toCharArray()));
        assertFalse(PassphraseValidator.matches("secret".toCharArray(), "secreT".toCharArray()));
        assertFalse(PassphraseValidator.matches("secret".toCharArray(), "secret!".toCharArray()));
    }

    @Test
    public void matchesComparesCharSequences() {
        assertTrue(PassphraseValidator.matches("secret", "secret"));
        assertFalse(PassphraseValidator.matches("secret", "other"));
        assertFalse(PassphraseValidator.matches("secret", null));
        assertTrue(PassphraseValidator.matches((CharSequence) null, null));
    }

    @Test
    public void validateRepeatedReportsMismatchBeforeEmpty() {
        assertEquals(Result.MISMATCH,
                PassphraseValidator.validateRepeated("secret".toCharArray(), "other".toCharArray()));
        assertEquals(Result.MISMATCH,
                PassphraseValidator.validateRepeated("".toCharArray(), "other".toCharArray()));
    }

    @Test
    public void validateRepeatedReportsEmptyAndOk() {
        assertEquals(Result.EMPTY,
                PassphraseValidator.validateRepeated(new char[0], new char[0]));
        assertEquals(Result.OK,
                PassphraseValidator.validateRepeated("secret".toCharArray(), "secret".toCharArray()));
    }

    @Test
    public void validateSymmetricPassphraseHandlesNullEmptyAndOk() {
        assertEquals(Result.MISMATCH, PassphraseValidator.validateSymmetricPassphrase(null));
        assertEquals(Result.EMPTY, PassphraseValidator.validateSymmetricPassphrase(new Passphrase("")));
        assertEquals(Result.OK, PassphraseValidator.validateSymmetricPassphrase(new Passphrase("secret")));
    }

    @Test
    public void isEmptyDetectsMissingPassphrase() {
        assertTrue(PassphraseValidator.isEmpty(new char[0]));
        assertTrue(PassphraseValidator.isEmpty(null));
        assertFalse(PassphraseValidator.isEmpty("x".toCharArray()));
    }
}
