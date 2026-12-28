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

import android.content.Intent;
import android.view.ActionMode;
import androidx.fragment.app.Fragment;

import org.sufficientlysecure.keychain.R;
import org.sufficientlysecure.keychain.operations.results.EditKeyResult;
import org.sufficientlysecure.keychain.service.SaveKeyringParcel;
import org.sufficientlysecure.keychain.ui.base.CryptoOperationHelper;

public final class EditKeyOperationHelper {
    public interface SaveKeyringParcelProvider {
        SaveKeyringParcel get();
    }

    private EditKeyOperationHelper() {
    }

    public static CryptoOperationHelper<SaveKeyringParcel, EditKeyResult> start(
            Fragment fragment, ActionMode mode, SaveKeyringParcelProvider provider) {
        CryptoOperationHelper.Callback<SaveKeyringParcel, EditKeyResult> callback =
                new CryptoOperationHelper.Callback<SaveKeyringParcel, EditKeyResult>() {
                    @Override
                    public SaveKeyringParcel createOperationInput() {
                        return provider.get();
                    }

                    @Override
                    public void onCryptoOperationSuccess(EditKeyResult result) {
                        mode.finish();
                        result.createNotify(fragment.getActivity()).show();
                    }

                    @Override
                    public void onCryptoOperationCancelled() {
                        mode.finish();
                    }

                    @Override
                    public void onCryptoOperationError(EditKeyResult result) {
                        mode.finish();
                        result.createNotify(fragment.getActivity()).show();
                    }

                    @Override
                    public boolean onCryptoSetProgress(String msg, int progress, int max) {
                        return false;
                    }
                };
        CryptoOperationHelper<SaveKeyringParcel, EditKeyResult> helper =
                new CryptoOperationHelper<>(1, fragment, callback, R.string.progress_saving);
        helper.cryptoOperation();
        return helper;
    }

    public static void handleActivityResult(CryptoOperationHelper<?, ?> helper,
            int requestCode, int resultCode, Intent data) {
        if (helper != null) {
            helper.handleActivityResult(requestCode, resultCode, data);
        }
    }
}
