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

import androidx.fragment.app.DialogFragment;
import androidx.fragment.app.FragmentActivity;

public abstract class BaseRemoteActivity<P> extends FragmentActivity {
    private P presenter;

    protected abstract P createPresenter();

    protected abstract DialogFragment createDialogFragment();

    protected abstract void setupPresenterFromIntent(Intent intent);

    protected void onCreateBeforeDialog(Bundle savedInstanceState) {
    }

    protected String getDialogFragmentTag() {
        return "requestKeyDialog";
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        presenter = createPresenter();
        onCreateBeforeDialog(savedInstanceState);

        if (savedInstanceState == null) {
            createDialogFragment().show(getSupportFragmentManager(), getDialogFragmentTag());
        }
    }

    @Override
    protected void onStart() {
        super.onStart();

        setupPresenterFromIntent(getIntent());
    }

    public P getPresenter() {
        return presenter;
    }
}
