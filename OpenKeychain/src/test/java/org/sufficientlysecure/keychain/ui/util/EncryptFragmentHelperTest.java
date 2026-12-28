package org.sufficientlysecure.keychain.ui.util;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;

import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.sufficientlysecure.keychain.Constants;
import org.sufficientlysecure.keychain.KeychainTestRunner;
import org.sufficientlysecure.keychain.R;
import org.sufficientlysecure.keychain.pgp.PgpSecurityConstants.OpenKeychainCompressionAlgorithmTags;
import org.sufficientlysecure.keychain.pgp.PgpSignEncryptData;
import org.sufficientlysecure.keychain.util.Passphrase;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

@RunWith(KeychainTestRunner.class)
public class EncryptFragmentHelperTest {

    @Test
    public void readBooleanOptionPrefersArgumentValue() {
        Bundle args = new Bundle();
        args.putBoolean("option", true);
        assertTrue(EncryptFragmentHelper.readBooleanOption(args, "option", false, false));

        args.putBoolean("option", false);
        assertFalse(EncryptFragmentHelper.readBooleanOption(args, "option", true, true));
    }

    @Test
    public void readBooleanOptionUsesPreferenceDefaultWhenAbsent() {
        Bundle args = new Bundle();
        assertTrue(EncryptFragmentHelper.readBooleanOption(args, "option", false, true));
        assertFalse(EncryptFragmentHelper.readBooleanOption(args, "option", true, false));
    }

    @Test
    public void validateAsymmetricKeysForFilesRequiresEncryptionKey() {
        assertEquals(R.string.select_encryption_key, EncryptFragmentHelper.validateAsymmetricKeys(
                null, Constants.key.none, EncryptFragmentHelper.AsymmetricKeyPolicy.FILES));
        assertEquals(R.string.select_encryption_key, EncryptFragmentHelper.validateAsymmetricKeys(
                new long[0], Constants.key.none, EncryptFragmentHelper.AsymmetricKeyPolicy.FILES));
        assertEquals(R.string.error_detached_signature, EncryptFragmentHelper.validateAsymmetricKeys(
                null, 123L, EncryptFragmentHelper.AsymmetricKeyPolicy.FILES));
        assertEquals(R.string.error_detached_signature, EncryptFragmentHelper.validateAsymmetricKeys(
                new long[0], 123L, EncryptFragmentHelper.AsymmetricKeyPolicy.FILES));
        assertEquals(EncryptFragmentHelper.NO_ERROR, EncryptFragmentHelper.validateAsymmetricKeys(
                new long[] { 123L }, Constants.key.none, EncryptFragmentHelper.AsymmetricKeyPolicy.FILES));
    }

    @Test
    public void validateAsymmetricKeysForTextAllowsSigningOnly() {
        assertEquals(R.string.error_no_encryption_or_signature_key,
                EncryptFragmentHelper.validateAsymmetricKeys(
                        null, Constants.key.none, EncryptFragmentHelper.AsymmetricKeyPolicy.TEXT));
        assertEquals(EncryptFragmentHelper.NO_ERROR, EncryptFragmentHelper.validateAsymmetricKeys(
                null, 123L, EncryptFragmentHelper.AsymmetricKeyPolicy.TEXT));
        assertEquals(EncryptFragmentHelper.NO_ERROR, EncryptFragmentHelper.validateAsymmetricKeys(
                new long[] { 123L }, Constants.key.none, EncryptFragmentHelper.AsymmetricKeyPolicy.TEXT));
    }

    @Test
    public void validateSymmetricPassphraseMapsValidationResults() {
        assertEquals(R.string.passphrases_do_not_match,
                EncryptFragmentHelper.validateSymmetricPassphrase(null));
        assertEquals(R.string.passphrase_must_not_be_empty,
                EncryptFragmentHelper.validateSymmetricPassphrase(new Passphrase("")));
        assertEquals(EncryptFragmentHelper.NO_ERROR,
                EncryptFragmentHelper.validateSymmetricPassphrase(new Passphrase("secret")));
    }

    @Test
    public void createDataBuilderAppliesCommonOptions() {
        PgpSignEncryptData enabled = EncryptFragmentHelper.createDataBuilder(false, true, true, true).build();
        assertEquals(OpenKeychainCompressionAlgorithmTags.UNCOMPRESSED, enabled.getCompressionAlgorithm());
        assertTrue(enabled.isEnableAsciiArmorOutput());
        assertTrue(enabled.isCleartextSignature());
        assertTrue(enabled.isHiddenRecipients());

        PgpSignEncryptData defaults = EncryptFragmentHelper.createDataBuilder(true, false, false, false).build();
        assertEquals(OpenKeychainCompressionAlgorithmTags.USE_DEFAULT, defaults.getCompressionAlgorithm());
        assertFalse(defaults.isEnableAsciiArmorOutput());
        assertFalse(defaults.isCleartextSignature());
        assertFalse(defaults.isHiddenRecipients());
    }

    @Test
    public void extractRecipientEmailsIgnoresMissingAndDeduplicates() {
        String[] emails = EncryptFragmentHelper.extractRecipientEmails(new String[] {
                "Max Mustermann <max@example.com>",
                "Another Max <max@example.com>",
                "No Email",
                "Other <other@example.com>"
        });

        assertEquals(2, emails.length);
        assertEquals(new HashSet<>(Arrays.asList("max@example.com", "other@example.com")),
                new HashSet<>(Arrays.asList(emails)));
    }

    @Test
    public void extractRecipientEmailsHandlesNullUserIds() {
        assertNull(EncryptFragmentHelper.extractRecipientEmails(null));
    }

    @Test
    public void createTextSendIntentAddsTextTypeAndEmails() {
        Intent intent = EncryptFragmentHelper.createTextSendIntent(
                "hello".getBytes(), new String[] { "Max <max@example.com>" });

        assertEquals(Intent.ACTION_SEND, intent.getAction());
        assertEquals(Constants.MIME_TYPE_TEXT, intent.getType());
        assertEquals("hello", intent.getStringExtra(Intent.EXTRA_TEXT));
        assertArrayEquals(new String[] { "max@example.com" },
                intent.getStringArrayExtra(Intent.EXTRA_EMAIL));
    }

    @Test
    public void createTextSendIntentOmitsEmailsForSymmetricEncryption() {
        Intent intent = EncryptFragmentHelper.createTextSendIntent("hello".getBytes(), null);

        assertEquals(Intent.ACTION_SEND, intent.getAction());
        assertFalse(intent.hasExtra(Intent.EXTRA_EMAIL));
    }

    @Test
    public void createFileSendIntentUsesStreamForSingleAndMultipleFiles() {
        ArrayList<Uri> uris = new ArrayList<>();
        Uri firstUri = Uri.parse("content://example/first");
        uris.add(firstUri);

        Intent single = EncryptFragmentHelper.createFileSendIntent(uris, null);
        assertEquals(Intent.ACTION_SEND, single.getAction());
        assertEquals(Constants.MIME_TYPE_ENCRYPTED_ALTERNATE, single.getType());
        assertEquals(firstUri, single.getParcelableExtra(Intent.EXTRA_STREAM));
        assertFalse(single.hasExtra(Intent.EXTRA_EMAIL));

        uris.add(Uri.parse("content://example/second"));
        Intent multiple = EncryptFragmentHelper.createFileSendIntent(
                uris, new String[] { "Max <max@example.com>" });
        assertEquals(Intent.ACTION_SEND_MULTIPLE, multiple.getAction());
        assertEquals(Constants.MIME_TYPE_ENCRYPTED_ALTERNATE, multiple.getType());
        assertTrue(multiple.hasExtra(Intent.EXTRA_STREAM));
        assertArrayEquals(new String[] { "max@example.com" },
                multiple.getStringArrayExtra(Intent.EXTRA_EMAIL));
    }
}
