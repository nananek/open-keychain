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


import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.fragment.app.FragmentActivity;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.CheckBox;
import android.widget.TextView;

import org.sufficientlysecure.keychain.Constants;
import org.sufficientlysecure.keychain.R;
import org.sufficientlysecure.keychain.daos.KeyRepository;
import org.sufficientlysecure.keychain.model.UnifiedKeyInfo;
import org.sufficientlysecure.keychain.operations.results.ExportResult;
import org.sufficientlysecure.keychain.provider.TemporaryFileProvider;
import org.sufficientlysecure.keychain.service.BackupKeyringParcel;
import org.sufficientlysecure.keychain.service.input.CryptoInputParcel;
import org.sufficientlysecure.keychain.ui.base.CryptoOperationFragment;
import org.sufficientlysecure.keychain.ui.util.BackupFileHelper;
import org.sufficientlysecure.keychain.ui.util.KeyFormattingUtils;
import org.sufficientlysecure.keychain.util.Numeric9x4PassphraseUtil;
import org.sufficientlysecure.keychain.util.Passphrase;

public class BackupCodeFragment extends CryptoOperationFragment<BackupKeyringParcel, ExportResult> {

    public static final String ARG_BACKUP_CODE = "backup_code";
    public static final String ARG_EXPORT_SECRET = "export_secret";
    public static final String ARG_EXECUTE_BACKUP_OPERATION = "execute_backup_operation";
    public static final String ARG_MASTER_KEY_IDS = "master_key_ids";

    public static final int REQUEST_SAVE = 1;

    private boolean mExportSecret;
    private long[] mMasterKeyIds;
    Passphrase mBackupCode;
    private boolean mExecuteBackupOperation;

    private Uri mCachedBackupUri;
    private boolean mShareNotSave;
    private View buttonSave;
    private View buttonShare;
    private View buttonExport;

    public static BackupCodeFragment newInstance(long[] masterKeyIds, boolean exportSecret,
                                                 boolean executeBackupOperation) {
        BackupCodeFragment frag = new BackupCodeFragment();

        Passphrase backupCode = Numeric9x4PassphraseUtil.generateNumeric9x4Passphrase();

        Bundle args = new Bundle();
        args.putParcelable(ARG_BACKUP_CODE, backupCode);
        args.putLongArray(ARG_MASTER_KEY_IDS, masterKeyIds);
        args.putBoolean(ARG_EXPORT_SECRET, exportSecret);
        args.putBoolean(ARG_EXECUTE_BACKUP_OPERATION, executeBackupOperation);
        frag.setArguments(args);

        return frag;
    }

    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, @Nullable ViewGroup container, @Nullable Bundle savedInstanceState) {
        View view = inflater.inflate(R.layout.backup_code_fragment, container, false);

        Bundle args = getArguments();
        mBackupCode = args.getParcelable(ARG_BACKUP_CODE);
        mMasterKeyIds = args.getLongArray(ARG_MASTER_KEY_IDS);
        mExportSecret = args.getBoolean(ARG_EXPORT_SECRET);
        mExecuteBackupOperation = args.getBoolean(ARG_EXECUTE_BACKUP_OPERATION, true);

        TextView backupKeysSummary = view.findViewById(R.id.backup_keys_summary);
        backupKeysSummary.setText(buildBackupSummary(requireContext()));

        {
            TextView[] codeDisplayText = getTransferCodeTextViews(view, R.id.transfer_code_display);

            // set backup code in code TextViews
            char[] backupCode = mBackupCode.getCharArray();
            for (int i = 0; i < codeDisplayText.length; i++) {
                codeDisplayText[i].setText(backupCode, i * 5, 4);
            }

            // set background to null in TextViews - this will retain padding from EditText style!
            for (TextView textView : codeDisplayText) {
                // noinspection deprecation, setBackground(Drawable) is API level >=16
                textView.setBackgroundDrawable(null);
            }
        }

        buttonSave = view.findViewById(R.id.button_backup_save);
        buttonShare = view.findViewById(R.id.button_backup_share);
        buttonExport = view.findViewById(R.id.button_backup_export);

        if (mExecuteBackupOperation) {
            buttonSave.setOnClickListener(v -> {
                mShareNotSave = false;
                startBackup();
            });

            buttonShare.setOnClickListener(v -> {
                mShareNotSave = true;
                startBackup();
            });
        } else {
            view.findViewById(R.id.button_bar_backup).setVisibility(View.GONE);
            buttonExport.setVisibility(View.VISIBLE);
            buttonExport.setOnClickListener(v -> startBackup());
        }

        ((CheckBox) view.findViewById(R.id.check_backup_code_written)).setOnCheckedChangeListener(
                (buttonView, isChecked) -> {
                    buttonSave.setEnabled(isChecked);
                    buttonShare.setEnabled(isChecked);
                    buttonExport.setEnabled(isChecked);
                });

        view.findViewById(R.id.button_faq).setOnClickListener(v -> showFaq());
        return view;
    }

    private CharSequence buildBackupSummary(Context context) {
        StringBuilder summary = new StringBuilder();
        if (mMasterKeyIds == null || mMasterKeyIds.length == 0) {
            summary.append(context.getString(mExportSecret
                    ? R.string.backup_code_all_keys_secret
                    : R.string.backup_code_all_keys_public));
        } else {
            KeyRepository keyRepository = KeyRepository.create(context);
            summary.append(context.getString(R.string.backup_code_keys_included));
            for (long masterKeyId : mMasterKeyIds) {
                UnifiedKeyInfo keyInfo = keyRepository.getUnifiedKeyInfo(masterKeyId);
                String keyName = keyInfo != null
                        ? keyInfo.user_id()
                        : context.getString(R.string.backup_code_unknown_key);
                boolean includeSecret = mExportSecret && keyInfo != null && keyInfo.has_any_secret();
                String keyType = context.getString(includeSecret
                        ? R.string.backup_code_key_contains_secret
                        : R.string.backup_code_key_public_only);
                summary.append('\n').append(context.getString(R.string.backup_code_key_line,
                        keyName, KeyFormattingUtils.beautifyKeyIdWithPrefix(masterKeyId), keyType));
            }
        }
        if (mExportSecret) {
            summary.append("\n\n").append(context.getString(R.string.backup_code_secret_warning));
        }
        return summary;
    }

    @NonNull
    private TextView[] getTransferCodeTextViews(View view, int transferCodeViewGroupId) {
        ViewGroup transferCodeGroup = view.findViewById(transferCodeViewGroupId);
        TextView[] codeDisplayText = new TextView[9];
        codeDisplayText[0] = transferCodeGroup.findViewById(R.id.transfer_code_block_1);
        codeDisplayText[1] = transferCodeGroup.findViewById(R.id.transfer_code_block_2);
        codeDisplayText[2] = transferCodeGroup.findViewById(R.id.transfer_code_block_3);
        codeDisplayText[3] = transferCodeGroup.findViewById(R.id.transfer_code_block_4);
        codeDisplayText[4] = transferCodeGroup.findViewById(R.id.transfer_code_block_5);
        codeDisplayText[5] = transferCodeGroup.findViewById(R.id.transfer_code_block_6);
        codeDisplayText[6] = transferCodeGroup.findViewById(R.id.transfer_code_block_7);
        codeDisplayText[7] = transferCodeGroup.findViewById(R.id.transfer_code_block_8);
        codeDisplayText[8] = transferCodeGroup.findViewById(R.id.transfer_code_block_9);
        return codeDisplayText;
    }

    private void showFaq() {
        HelpActivity.startHelpActivity(getActivity(), HelpActivity.TAB_FAQ);
    }

    private void startBackup() {
        FragmentActivity activity = getActivity();
        if (activity == null) {
            return;
        }

        String filename = BackupFileHelper.buildBackupFilename(mExportSecret);

        // if we don't want to execute the actual operation outside of this activity, drop out here
        if (!mExecuteBackupOperation) {
            ((BackupActivity) getActivity()).handleBackupOperation(
                    CryptoInputParcel.createCryptoInputParcel(mBackupCode));
            return;
        }

        if (mCachedBackupUri == null) {
            mCachedBackupUri = TemporaryFileProvider.createFile(activity, filename,
                    Constants.MIME_TYPE_ENCRYPTED_ALTERNATE);

            cryptoOperation(CryptoInputParcel.createCryptoInputParcel(mBackupCode));
            return;
        }

        if (mShareNotSave) {
            BackupFileHelper.shareBackupFile(this, mCachedBackupUri,
                    Constants.MIME_TYPE_ENCRYPTED_ALTERNATE);
        } else {
            BackupFileHelper.saveBackupFile(this, mCachedBackupUri, filename, false, REQUEST_SAVE);
        }

    }

    @Override
    public void onActivityResult(int requestCode, int resultCode, Intent data) {
        if (requestCode != REQUEST_SAVE) {
            super.onActivityResult(requestCode, resultCode, data);
            return;
        }

        if (resultCode != FragmentActivity.RESULT_OK) {
            return;
        }

        FragmentActivity activity = getActivity();
        if (activity == null) {
            return;
        }
        BackupFileHelper.copyBackupUri(activity, mCachedBackupUri, data.getData());
    }

    @Nullable
    @Override
    public BackupKeyringParcel createOperationInput() {
        return BackupKeyringParcel
                .create(mMasterKeyIds, mExportSecret, true, true, mCachedBackupUri);
    }

    @Override
    public void onCryptoOperationSuccess(ExportResult result) {
        startBackup();
    }

    @Override
    public void onCryptoOperationError(ExportResult result) {
        result.createNotify(getActivity()).show();
        mCachedBackupUri = null;
    }

    @Override
    public void onCryptoOperationCancelled() {
        mCachedBackupUri = null;
    }

}
