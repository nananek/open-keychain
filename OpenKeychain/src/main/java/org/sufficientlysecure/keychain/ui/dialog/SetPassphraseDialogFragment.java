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

package org.sufficientlysecure.keychain.ui.dialog;


import android.app.Activity;
import android.app.Dialog;
import android.content.DialogInterface;
import android.os.Bundle;
import android.os.Messenger;
import android.view.LayoutInflater;
import android.view.View;
import android.widget.CheckBox;
import android.widget.CompoundButton;
import android.widget.EditText;
import android.widget.Toast;

import org.sufficientlysecure.keychain.R;
import org.sufficientlysecure.keychain.util.Passphrase;
import org.sufficientlysecure.keychain.util.PassphraseValidator;


public class SetPassphraseDialogFragment extends BaseInputDialogFragment {
    private static final String ARG_TITLE = "title";

    public static final int MESSAGE_OKAY = 1;

    public static final String MESSAGE_NEW_PASSPHRASE = "new_passphrase";

    private EditText mPassphraseEditText;
    private EditText mPassphraseAgainEditText;
    private CheckBox mNoPassphraseCheckBox;

    /**
     * Creates new instance of this dialog fragment
     *
     * @param title     title of dialog
     * @param messenger to communicate back after setting the passphrase
     * @return
     */
    public static SetPassphraseDialogFragment newInstance(Messenger messenger, int title) {
        SetPassphraseDialogFragment frag = new SetPassphraseDialogFragment();
        Bundle args = new Bundle();
        args.putInt(ARG_TITLE, title);
        args.putParcelable(ARG_MESSENGER, messenger);

        frag.setArguments(args);

        return frag;
    }

    @Override
    protected boolean hideKeyboardOnDismiss() {
        return true;
    }

    /**
     * Creates dialog
     */
    @Override
    public Dialog onCreateDialog(Bundle savedInstanceState) {
        final Activity activity = getActivity();

        int title = getArguments().getInt(ARG_TITLE);

        CustomAlertDialogBuilder alert = new CustomAlertDialogBuilder(activity);

        alert.setTitle(title);

        LayoutInflater inflater = activity.getLayoutInflater();
        View view = inflater.inflate(R.layout.passphrase_repeat_dialog, null);
        alert.setView(view);

        mPassphraseEditText = view.findViewById(R.id.passphrase_passphrase);
        mPassphraseAgainEditText = view.findViewById(R.id.passphrase_passphrase_again);
        mNoPassphraseCheckBox = view.findViewById(R.id.passphrase_no_passphrase);

        mNoPassphraseCheckBox.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                mPassphraseEditText.setEnabled(!isChecked);
                mPassphraseAgainEditText.setEnabled(!isChecked);
            }
        });

        alert.setPositiveButton(android.R.string.ok, new DialogInterface.OnClickListener() {

            @Override
            public void onClick(DialogInterface dialog, int id) {
                dismiss();

                Passphrase passphrase1 = new Passphrase();
                if (mNoPassphraseCheckBox.isChecked()) {
                    passphrase1.setEmpty();
                } else {
                    passphrase1 = new Passphrase(mPassphraseEditText);
                    Passphrase passphrase2 = new Passphrase(mPassphraseAgainEditText);
                    PassphraseValidator.Result result = PassphraseValidator.validateRepeated(
                            passphrase1.getCharArray(), passphrase2.getCharArray());
                    if (result == PassphraseValidator.Result.MISMATCH) {
                        Toast.makeText(
                                activity,
                                getString(R.string.error_message,
                                        getString(R.string.passphrases_do_not_match)), Toast.LENGTH_SHORT
                        )
                                .show();
                        return;
                    }

                    if (result == PassphraseValidator.Result.EMPTY) {
                        Toast.makeText(
                                activity,
                                getString(R.string.error_message,
                                        getString(R.string.passphrase_must_not_be_empty)),
                                Toast.LENGTH_SHORT
                        ).show();
                        return;
                    }
                }

                // return resulting data back to activity
                Bundle data = new Bundle();
                data.putParcelable(MESSAGE_NEW_PASSPHRASE, passphrase1);

                sendMessageToHandler(MESSAGE_OKAY, data);
            }
        });

        alert.setNegativeButton(android.R.string.cancel, new DialogInterface.OnClickListener() {

            @Override
            public void onClick(DialogInterface dialog, int id) {
                dismiss();
            }
        });

        openKeyboard(mPassphraseEditText);
        setupImeActionDone(mPassphraseAgainEditText);

        return alert.show();
    }
}
