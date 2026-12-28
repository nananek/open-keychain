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
import android.graphics.drawable.Drawable;
import android.view.LayoutInflater;
import android.view.View;
import android.view.View.OnClickListener;
import android.widget.Button;
import android.widget.ImageView;
import android.widget.TextView;

import androidx.fragment.app.DialogFragment;

import org.sufficientlysecure.keychain.R;
import org.sufficientlysecure.keychain.remote.ui.RemoteRegisterPresenter.RemoteRegisterView;


public class RemoteRegisterActivity extends BaseRemoteActivity<RemoteRegisterPresenter> {
    public static final String EXTRA_PACKAGE_NAME = "package_name";
    public static final String EXTRA_PACKAGE_SIGNATURE = "package_signature";
    public static final String EXTRA_DATA = "data";


    @Override
    protected RemoteRegisterPresenter createPresenter() {
        return new RemoteRegisterPresenter(getBaseContext());
    }

    @Override
    protected DialogFragment createDialogFragment() {
        return new RemoteRegisterDialogFragment();
    }

    @Override
    protected void setupPresenterFromIntent(Intent intent) {
        Intent resultData = intent.getParcelableExtra(EXTRA_DATA);
        String packageName = intent.getStringExtra(EXTRA_PACKAGE_NAME);
        byte[] packageSignature = intent.getByteArrayExtra(EXTRA_PACKAGE_SIGNATURE);

        getPresenter().setupFromIntentData(resultData, packageName, packageSignature);
    }

    public static class RemoteRegisterDialogFragment
            extends BaseRemoteDialogFragment<RemoteRegisterPresenter, RemoteRegisterView> {
        private Button buttonAllow;
        private Button buttonCancel;

        @Override
        protected int getLayoutResource() {
            return R.layout.api_remote_register_app;
        }

        @Override
        protected RemoteRegisterPresenter getActivityPresenter() {
            return ((RemoteRegisterActivity) requireActivity()).getPresenter();
        }

        @Override
        protected void setPresenterView(RemoteRegisterPresenter presenter, RemoteRegisterView view) {
            presenter.setView(view);
        }

        @Override
        protected void onPresenterCancel(RemoteRegisterPresenter presenter) {
            presenter.onCancel();
        }

        @Override
        protected void onCreateDialogView(View view, LayoutInflater layoutInflater) {
            buttonAllow = view.findViewById(R.id.button_allow);
            buttonCancel = view.findViewById(R.id.button_cancel);
        }

        @Override
        protected RemoteRegisterView createMvpView(View view, LayoutInflater layoutInflater) {
            final TextView titleText = view.findViewById(R.id.api_register_text);
            final ImageView iconClientApp = view.findViewById(R.id.icon_client_app);

            return new RemoteRegisterView() {
                @Override
                public void finishWithResult(Intent resultIntent) {
                    finishActivityWithResult(resultIntent);
                }

                @Override
                public void finishAsCancelled() {
                    finishActivityAsCancelled();
                }

                @Override
                public void setTitleText(String text) {
                    titleText.setText(text);
                }

                @Override
                public void setTitleClientIcon(Drawable drawable) {
                    iconClientApp.setImageDrawable(drawable);
                }
            };
        }

        @Override
        protected void setupListenersForPresenter() {
            buttonAllow.setOnClickListener(new OnClickListener() {
                @Override
                public void onClick(View view) {
                    presenter.onClickAllow();
                }
            });

            buttonCancel.setOnClickListener(new OnClickListener() {
                @Override
                public void onClick(View view) {
                    presenter.onClickCancel();
                }
            });
        }
    }

}
