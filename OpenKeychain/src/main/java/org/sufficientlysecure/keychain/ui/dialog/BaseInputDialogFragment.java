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

import android.content.DialogInterface;
import android.view.KeyEvent;
import android.view.inputmethod.EditorInfo;
import android.widget.Button;
import android.widget.TextView;

import androidx.appcompat.app.AlertDialog;

import org.sufficientlysecure.keychain.ui.util.KeyboardHelper;

public abstract class BaseInputDialogFragment extends BaseMessengerDialogFragment
        implements TextView.OnEditorActionListener {

    protected boolean hideKeyboardOnDismiss() {
        return false;
    }

    @Override
    public void onDismiss(DialogInterface dialog) {
        super.onDismiss(dialog);

        if (hideKeyboardOnDismiss()) {
            KeyboardHelper.hideKeyboard(this);
        }
    }

    protected void openKeyboard(TextView textView) {
        KeyboardHelper.openKeyboardOnFocus(this, textView);
    }

    protected void setupImeActionDone(TextView textView) {
        textView.setImeActionLabel(getString(android.R.string.ok), EditorInfo.IME_ACTION_DONE);
        textView.setOnEditorActionListener(this);
    }

    /**
     * Associate the "done" button on the soft keyboard with the okay button in the view
     */
    @Override
    public boolean onEditorAction(TextView v, int actionId, KeyEvent event) {
        if (EditorInfo.IME_ACTION_DONE == actionId) {
            AlertDialog dialog = (AlertDialog) getDialog();
            Button bt = dialog.getButton(AlertDialog.BUTTON_POSITIVE);

            bt.performClick();
            return true;
        }
        return false;
    }
}
