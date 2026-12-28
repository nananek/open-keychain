/*
 * Copyright (C) 2017 Schürmann & Breitmoser GbR
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

package org.sufficientlysecure.keychain.ui.util;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.Set;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.view.MenuItem;

import androidx.fragment.app.Fragment;
import org.openintents.openpgp.util.OpenPgpUtils;
import org.sufficientlysecure.keychain.Constants;
import org.sufficientlysecure.keychain.R;
import org.sufficientlysecure.keychain.pgp.KeyRing;
import org.sufficientlysecure.keychain.pgp.PgpSecurityConstants.OpenKeychainCompressionAlgorithmTags;
import org.sufficientlysecure.keychain.pgp.PgpSignEncryptData;
import org.sufficientlysecure.keychain.ui.EncryptActivity;
import org.sufficientlysecure.keychain.ui.EncryptModeFragment;
import org.sufficientlysecure.keychain.ui.util.Notify.ActionListener;
import org.sufficientlysecure.keychain.ui.util.Notify.Style;
import org.sufficientlysecure.keychain.util.Passphrase;
import org.sufficientlysecure.keychain.util.PassphraseValidator;

public final class EncryptFragmentHelper {

    public static final int NO_ERROR = 0;

    public enum AsymmetricKeyPolicy {
        FILES,
        TEXT
    }

    public interface PreferenceSaver {
        void save();
    }

    private EncryptFragmentHelper() {
    }

    public static void checkEncryptActivityContext(Context context) {
        if (!(context instanceof EncryptActivity)) {
            throw new AssertionError(context + " must inherit from EncryptionActivity");
        }
    }

    public static boolean readBooleanOption(Bundle args, String key, boolean defaultValue,
            boolean preferenceDefault) {
        return args.containsKey(key) ? args.getBoolean(key, defaultValue) : preferenceDefault;
    }

    public static void toggleBooleanOption(Fragment fragment, MenuItem item, boolean value,
            int enabledMessage, int disabledMessage, final PreferenceSaver preferenceSaver) {
        item.setChecked(value);
        final int message = value ? enabledMessage : disabledMessage;

        Notify.create(fragment.getActivity(), message, Notify.LENGTH_LONG, Style.OK,
                new ActionListener() {
                    @Override
                    public void onAction() {
                        preferenceSaver.save();
                        Notify.create(fragment.getActivity(), message,
                                Notify.LENGTH_SHORT, Style.OK, null, R.string.btn_saved)
                                .show(fragment, false);
                    }
                }, R.string.btn_save_default).show(fragment);
    }

    public static PgpSignEncryptData.Builder createDataBuilder(boolean useCompression,
            boolean hiddenRecipients, boolean cleartextSignature, boolean asciiArmor) {
        PgpSignEncryptData.Builder data = PgpSignEncryptData.builder();
        if (cleartextSignature) {
            data.setCleartextSignature(true);
        }
        if (!useCompression) {
            data.setCompressionAlgorithm(OpenKeychainCompressionAlgorithmTags.UNCOMPRESSED);
        }
        data.setHiddenRecipients(hiddenRecipients);
        data.setEnableAsciiArmorOutput(asciiArmor);
        return data;
    }

    public static int configureRecipientAndSignature(PgpSignEncryptData.Builder data,
            EncryptModeFragment modeFragment, boolean selfEncrypt, AsymmetricKeyPolicy policy) {
        if (modeFragment.isAsymmetric()) {
            long[] encryptionKeyIds = modeFragment.getAsymmetricEncryptionKeyIds();
            long signingKeyId = modeFragment.getAsymmetricSigningKeyId();

            int errorRes = validateAsymmetricKeys(encryptionKeyIds, signingKeyId, policy);
            if (errorRes != NO_ERROR) {
                return errorRes;
            }

            data.setEncryptionMasterKeyIds(encryptionKeyIds);
            data.setSignatureMasterKeyId(signingKeyId);
            if (signingKeyId != Constants.key.none && selfEncrypt) {
                data.setAdditionalEncryptId(signingKeyId);
            }
        } else {
            Passphrase passphrase = modeFragment.getSymmetricPassphrase();
            int errorRes = validateSymmetricPassphrase(passphrase);
            if (errorRes != NO_ERROR) {
                return errorRes;
            }
            data.setSymmetricPassphrase(passphrase);
        }
        return NO_ERROR;
    }

    public static int validateAsymmetricKeys(long[] encryptionKeyIds, long signingKeyId,
            AsymmetricKeyPolicy policy) {
        boolean gotEncryptionKeys = encryptionKeyIds != null && encryptionKeyIds.length > 0;
        switch (policy) {
            case FILES:
                if (!gotEncryptionKeys && signingKeyId != Constants.key.none) {
                    return R.string.error_detached_signature;
                }
                if (!gotEncryptionKeys) {
                    return R.string.select_encryption_key;
                }
                return NO_ERROR;
            case TEXT:
                if (!gotEncryptionKeys && signingKeyId == Constants.key.none) {
                    return R.string.error_no_encryption_or_signature_key;
                }
                return NO_ERROR;
            default:
                throw new AssertionError("Unhandled asymmetric key policy: " + policy);
        }
    }

    public static int validateSymmetricPassphrase(Passphrase passphrase) {
        PassphraseValidator.Result result = PassphraseValidator.validateSymmetricPassphrase(passphrase);
        switch (result) {
            case MISMATCH:
                return R.string.passphrases_do_not_match;
            case EMPTY:
                return R.string.passphrase_must_not_be_empty;
            case OK:
                return NO_ERROR;
            default:
                throw new AssertionError("Unhandled passphrase validation result: " + result);
        }
    }

    public static String[] getAsymmetricEncryptionUserIds(EncryptModeFragment modeFragment) {
        if (!modeFragment.isAsymmetric()) {
            return null;
        }
        return modeFragment.getAsymmetricEncryptionUserIds();
    }

    public static String[] extractRecipientEmails(String[] encryptionUserIds) {
        if (encryptionUserIds == null) {
            return null;
        }

        Set<String> users = new HashSet<>();
        for (String user : encryptionUserIds) {
            OpenPgpUtils.UserId userId = KeyRing.splitUserId(user);
            if (userId.email != null) {
                users.add(userId.email);
            }
        }
        return users.toArray(new String[users.size()]);
    }

    public static Intent createFileSendIntent(ArrayList<Uri> outputUris, String[] encryptionUserIds) {
        Intent sendIntent;
        if (outputUris.size() == 1) {
            sendIntent = new Intent(Intent.ACTION_SEND);
            sendIntent.putExtra(Intent.EXTRA_STREAM, outputUris.get(0));
        } else {
            sendIntent = new Intent(Intent.ACTION_SEND_MULTIPLE);
            sendIntent.putExtra(Intent.EXTRA_STREAM, outputUris);
        }
        sendIntent.setType(Constants.MIME_TYPE_ENCRYPTED_ALTERNATE);
        addRecipientEmails(sendIntent, encryptionUserIds);
        return sendIntent;
    }

    public static Intent createTextSendIntent(byte[] resultBytes, String[] encryptionUserIds) {
        Intent sendIntent = new Intent(Intent.ACTION_SEND);
        sendIntent.setType(Constants.MIME_TYPE_TEXT);
        sendIntent.putExtra(Intent.EXTRA_TEXT, new String(resultBytes));
        addRecipientEmails(sendIntent, encryptionUserIds);
        return sendIntent;
    }

    private static void addRecipientEmails(Intent sendIntent, String[] encryptionUserIds) {
        if (encryptionUserIds == null) {
            return;
        }
        sendIntent.putExtra(Intent.EXTRA_EMAIL, extractRecipientEmails(encryptionUserIds));
    }

    public static boolean copyTextToClipboard(Activity activity, String label, String text) {
        ClipboardManager clipMan = (ClipboardManager) activity.getSystemService(Context.CLIPBOARD_SERVICE);
        if (clipMan == null) {
            Notify.create(activity, R.string.error_clipboard_copy, Style.ERROR).show();
            return false;
        }
        clipMan.setPrimaryClip(ClipData.newPlainText(label, text));
        return true;
    }

    public static boolean copyUriToClipboard(Activity activity, String label, String mimeType, Uri uri) {
        ClipboardManager clipMan = (ClipboardManager) activity.getSystemService(Context.CLIPBOARD_SERVICE);
        if (clipMan == null) {
            Notify.create(activity, R.string.error_clipboard_copy, Style.ERROR).show();
            return false;
        }
        ClipData clip = new ClipData(label, new String[] { mimeType }, new ClipData.Item(uri));
        clipMan.setPrimaryClip(clip);
        return true;
    }
}
