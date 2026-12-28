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

package org.sufficientlysecure.keychain.remote;

import java.util.Date;

import android.content.Context;
import android.content.Intent;

import androidx.annotation.Nullable;

import org.openintents.openpgp.OpenPgpDecryptionResult;
import org.openintents.openpgp.util.OpenPgpApi;
import org.sufficientlysecure.keychain.service.input.CryptoInputParcel;
import org.sufficientlysecure.keychain.util.Passphrase;

final class CryptoInputHelper {
    private CryptoInputHelper() {
    }

    static CryptoInputParcel getCryptoInputParcel(Context context, Intent data, boolean withSignatureTime) {
        return getCryptoInputParcel(context, data, withSignatureTime, null);
    }

    static CryptoInputParcel getCryptoInputParcel(Context context, Intent data, boolean withSignatureTime,
            @Nullable CryptoInputParcelCacheService.Binding binding) {
        CryptoInputParcel inputParcel = CryptoInputParcelCacheService.getCryptoInputParcel(context, data, binding);
        if (inputParcel == null) {
            inputParcel = withSignatureTime
                    ? CryptoInputParcel.createCryptoInputParcel(new Date())
                    : CryptoInputParcel.createCryptoInputParcel();
        }
        return inputParcel;
    }

    static CryptoInputParcel getCryptoInputParcelForApiCall(Context context, Intent data,
            boolean withSignatureTime) {
        return getCryptoInputParcelForApiCall(context, data, withSignatureTime, null);
    }

    static CryptoInputParcel getCryptoInputParcelForApiCall(Context context, Intent data,
            boolean withSignatureTime, @Nullable CryptoInputParcelCacheService.Binding binding) {
        CryptoInputParcel inputParcel = getCryptoInputParcel(context, data, withSignatureTime, binding);
        if (data.hasExtra(OpenPgpApi.EXTRA_PASSPHRASE)) {
            inputParcel = inputParcel.withPassphrase(
                    new Passphrase(data.getCharArrayExtra(OpenPgpApi.EXTRA_PASSPHRASE)), null);
        }
        return inputParcel;
    }

    static CryptoInputParcel applyDecryptionResult(Intent data, CryptoInputParcel inputParcel) {
        if (data.hasExtra(OpenPgpApi.EXTRA_DECRYPTION_RESULT)) {
            OpenPgpDecryptionResult decryptionResult =
                    data.getParcelableExtra(OpenPgpApi.EXTRA_DECRYPTION_RESULT);
            if (decryptionResult != null && decryptionResult.hasDecryptedSessionKey()) {
                inputParcel = inputParcel.withCryptoData(
                        decryptionResult.getSessionKey(), decryptionResult.getDecryptedSessionKey());
            }
        }
        return inputParcel;
    }
}
