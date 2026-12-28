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
import android.os.Bundle;
import android.os.Messenger;

import androidx.fragment.app.DialogFragment;

import org.sufficientlysecure.keychain.ui.util.MessengerHelper;

public abstract class BaseMessengerDialogFragment extends DialogFragment {
    protected static final String ARG_MESSENGER = "messenger";

    protected Messenger mMessenger;

    protected String getMessengerArgumentKey() {
        return ARG_MESSENGER;
    }

    /** Message to send when the dialog is cancelled, or 0 to send nothing. */
    protected int getCancelMessage() {
        return 0;
    }

    @Override
    public void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        Bundle args = getArguments();
        if (args != null) {
            mMessenger = args.getParcelable(getMessengerArgumentKey());
        }
    }

    @Override
    public void onCancel(DialogInterface dialog) {
        super.onCancel(dialog);

        if (getCancelMessage() != 0) {
            dismiss();
            sendMessageToHandler(getCancelMessage());
        }
    }

    protected void sendMessageToHandler(int what) {
        sendMessageToHandler(what, null);
    }

    protected void sendMessageToHandler(int what, Bundle data) {
        MessengerHelper.sendMessage(mMessenger, what, data);
    }
}
