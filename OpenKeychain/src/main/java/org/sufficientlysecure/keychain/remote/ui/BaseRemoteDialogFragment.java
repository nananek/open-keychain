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

import android.annotation.SuppressLint;
import android.app.Activity;
import android.app.Dialog;
import android.content.DialogInterface;
import android.content.Intent;
import android.os.Bundle;
import android.view.ContextThemeWrapper;
import android.view.LayoutInflater;
import android.view.View;

import androidx.annotation.NonNull;
import androidx.fragment.app.DialogFragment;
import androidx.fragment.app.FragmentActivity;

import org.sufficientlysecure.keychain.ui.dialog.CustomAlertDialogBuilder;
import org.sufficientlysecure.keychain.ui.util.ThemeChanger;

public abstract class BaseRemoteDialogFragment<P, V> extends DialogFragment {
    protected P presenter;
    protected V mvpView;

    protected abstract int getLayoutResource();

    protected abstract P getActivityPresenter();

    protected abstract void setPresenterView(P presenter, V view);

    protected abstract void onPresenterCancel(P presenter);

    protected void onCreateDialogView(View view, LayoutInflater layoutInflater) {
    }

    protected abstract void setupListenersForPresenter();

    protected abstract V createMvpView(View view, LayoutInflater layoutInflater);

    @NonNull
    @Override
    public Dialog onCreateDialog(Bundle savedInstanceState) {
        Activity activity = requireActivity();

        ContextThemeWrapper theme = ThemeChanger.getDialogThemeWrapper(activity);
        CustomAlertDialogBuilder alert = new CustomAlertDialogBuilder(theme);

        LayoutInflater layoutInflater = LayoutInflater.from(theme);
        @SuppressLint("InflateParams")
        View view = layoutInflater.inflate(getLayoutResource(), null, false);
        alert.setView(view);

        onCreateDialogView(view, layoutInflater);
        setupListenersForPresenter();
        mvpView = createMvpView(view, layoutInflater);

        return alert.create();
    }

    @Override
    public void onActivityCreated(Bundle savedInstanceState) {
        super.onActivityCreated(savedInstanceState);

        presenter = getActivityPresenter();
        setPresenterView(presenter, mvpView);
    }

    @Override
    public void onCancel(DialogInterface dialog) {
        super.onCancel(dialog);

        if (presenter != null) {
            onPresenterCancel(presenter);
        }
    }

    @Override
    public void onDismiss(DialogInterface dialog) {
        super.onDismiss(dialog);

        if (presenter != null) {
            setPresenterView(presenter, null);
            presenter = null;
        }
    }

    protected final void finishActivityWithResult(Intent resultIntent) {
        FragmentActivity activity = getActivity();
        if (activity == null) {
            return;
        }

        activity.setResult(Activity.RESULT_OK, resultIntent);
        activity.finish();
    }

    protected final void finishActivityWithOkResult() {
        FragmentActivity activity = getActivity();
        if (activity == null) {
            return;
        }

        activity.setResult(Activity.RESULT_OK);
        activity.finish();
    }

    protected final void finishActivityWithPassthroughData() {
        FragmentActivity activity = getActivity();
        if (activity == null) {
            return;
        }

        Intent passthroughData = activity.getIntent().getParcelableExtra(
                RemoteSecurityTokenOperationActivity.EXTRA_DATA);
        activity.setResult(Activity.RESULT_OK, passthroughData);
        activity.finish();
    }

    protected final void finishActivityAsCancelled() {
        FragmentActivity activity = getActivity();
        if (activity == null) {
            return;
        }

        activity.setResult(Activity.RESULT_CANCELED);
        activity.finish();
    }
}
