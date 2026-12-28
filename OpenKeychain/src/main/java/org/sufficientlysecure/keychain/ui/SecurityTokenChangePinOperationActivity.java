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

package org.sufficientlysecure.keychain.ui;


import java.io.IOException;

import android.content.Intent;
import android.os.Bundle;
import android.view.View;
import android.widget.TextView;

import org.sufficientlysecure.keychain.R;
import org.sufficientlysecure.keychain.securitytoken.operations.ModifyPinTokenOp;
import org.sufficientlysecure.keychain.securitytoken.SecurityTokenConnection;
import org.sufficientlysecure.keychain.securitytoken.SecurityTokenInfo;
import org.sufficientlysecure.keychain.service.input.SecurityTokenChangePinParcel;
import org.sufficientlysecure.keychain.ui.base.BaseSecurityTokenOperationActivity;
import org.sufficientlysecure.keychain.util.Passphrase;


/**
 * This class provides a communication interface to OpenPGP applications on ISO SmartCard compliant
 * NFC devices.
 * For the full specs, see http://g10code.com/docs/openpgp-card-2.0.pdf
 */
public class SecurityTokenChangePinOperationActivity extends BaseSecurityTokenOperationActivity {
    public static final String EXTRA_CHANGE_PIN_PARCEL = "change_pin_parcel";

    private TextView vErrorTextPin;

    private SecurityTokenChangePinParcel changePinInput;

    private SecurityTokenInfo resultTokenInfo;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        vErrorTextPin = findViewById(R.id.security_token_activity_4_error_text);
        findViewById(R.id.security_token_activity_4_back).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                Intent result = new Intent();
                result.putExtra(RESULT_TOKEN_INFO, resultTokenInfo);
                setResult(RESULT_CANCELED, result);
                finish();
            }
        });

        changePinInput = getIntent().getParcelableExtra(EXTRA_CHANGE_PIN_PARCEL);
    }

    @Override
    protected void doSecurityTokenInBackground(SecurityTokenConnection stConnection) throws IOException {
        Passphrase adminPin = new Passphrase(changePinInput.getAdminPin());
        ModifyPinTokenOp.create(stConnection, adminPin).modifyPw1Pin(changePinInput.getNewPin().getBytes());

        resultTokenInfo = stConnection.readTokenInfo();
    }

    @Override
    protected final void onSecurityTokenPostExecute(final SecurityTokenConnection stConnection) {
        Intent result = new Intent();
        result.putExtra(RESULT_TOKEN_INFO, resultTokenInfo);
        setResult(RESULT_OK, result);

        showFinishedAndFinishWhenTokenRemoved(stConnection);
    }

    @Override
    public void onSecurityTokenPinError(String error, SecurityTokenInfo tokeninfo) {
        resultTokenInfo = tokeninfo;

        pauseTagHandling();

        vErrorTextPin.setText(error);
        vAnimator.setDisplayedChild(4);

        nfcGuideView.setVisibility(View.GONE);
    }
}
