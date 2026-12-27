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

package org.sufficientlysecure.keychain.remote.ui;

import android.content.Intent;
import android.os.Bundle;
import androidx.fragment.app.Fragment;
import androidx.fragment.app.FragmentManager;

import org.openintents.openpgp.util.OpenPgpApi;
import org.sufficientlysecure.keychain.R;
import org.sufficientlysecure.keychain.remote.CryptoInputParcelCacheService;
import org.sufficientlysecure.keychain.service.input.CryptoInputParcel;
import org.sufficientlysecure.keychain.ui.BackupActivity;
import org.sufficientlysecure.keychain.ui.BackupCodeFragment;

public class RemoteBackupActivity extends BackupActivity {

    public static final String EXTRA_DATA = "data";
    public static final String EXTRA_CALLER_PACKAGE = "caller_package";
    public static final String EXTRA_CALLER_UID = "caller_uid";

    private Intent mPendingIntentData;
    private long[] mMasterKeyIds;
    private boolean mExportSecret;
    private String mCallerPackage;
    private int mCallerUid;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        // noinspection ConstantConditions, we know this activity has an action bar
        getSupportActionBar().setDisplayHomeAsUpEnabled(true);

        Intent intent = getIntent();
        mExportSecret = intent.getBooleanExtra(EXTRA_SECRET, false);
        mMasterKeyIds = intent.getLongArrayExtra(EXTRA_MASTER_KEY_IDS);
        mPendingIntentData = intent.getParcelableExtra(EXTRA_DATA);
        mCallerPackage = intent.getStringExtra(EXTRA_CALLER_PACKAGE);
        mCallerUid = intent.getIntExtra(EXTRA_CALLER_UID, -1);

        if (savedInstanceState == null) {
            // NOTE: return backup!
            Fragment frag = BackupCodeFragment.newInstance(mMasterKeyIds, mExportSecret, false);

            FragmentManager fragMan = getSupportFragmentManager();
            fragMan.beginTransaction()
                    .setCustomAnimations(0, 0)
                    .replace(R.id.content_frame, frag)
                    .commit();
        }

    }

    @Override
    public void handleBackupOperation(CryptoInputParcel inputParcel) {
        if (mPendingIntentData == null || mCallerPackage == null) {
            setResult(RESULT_CANCELED);
            finish();
            return;
        }

        // instead of handling the operation here directly,
        // cache inputParcel containing the backup code and return to client
        // Next time, the actual operation is directly executed.
        CryptoInputParcelCacheService.Binding binding = new CryptoInputParcelCacheService.Binding(
                mCallerPackage, mCallerUid, OpenPgpApi.ACTION_BACKUP, mMasterKeyIds, mExportSecret);
        CryptoInputParcelCacheService.addCryptoInputParcel(this, mPendingIntentData, inputParcel, binding);
        setResult(RESULT_OK, mPendingIntentData);
        finish();
    }

}
