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
import org.sufficientlysecure.keychain.remote.ui.RequestKeyPermissionPresenter.RequestKeyPermissionMvpView;
import org.sufficientlysecure.keychain.ui.util.KeyInfoFormatter;


public class RequestKeyPermissionActivity extends BaseRemoteActivity<RequestKeyPermissionPresenter> {
    public static final String EXTRA_PACKAGE_NAME = "package_name";
    public static final String EXTRA_REQUESTED_KEY_IDS = "requested_key_ids";


    @Override
    protected RequestKeyPermissionPresenter createPresenter() {
        return RequestKeyPermissionPresenter.createRequestKeyPermissionPresenter(getBaseContext());
    }

    @Override
    protected DialogFragment createDialogFragment() {
        return new RequestKeyPermissionFragment();
    }

    @Override
    protected void setupPresenterFromIntent(Intent intent) {
        String packageName = intent.getStringExtra(EXTRA_PACKAGE_NAME);
        long masterKeyIds[] = intent.getLongArrayExtra(EXTRA_REQUESTED_KEY_IDS);

        getPresenter().setupFromIntentData(packageName, masterKeyIds);
    }

    public static class RequestKeyPermissionFragment
            extends BaseRemoteDialogFragment<RequestKeyPermissionPresenter, RequestKeyPermissionMvpView> {
        private Button buttonCancel;
        private Button buttonAllow;

        @Override
        protected int getLayoutResource() {
            return R.layout.api_remote_request_key_permission;
        }

        @Override
        protected RequestKeyPermissionPresenter getActivityPresenter() {
            return ((RequestKeyPermissionActivity) requireActivity()).getPresenter();
        }

        @Override
        protected void setPresenterView(RequestKeyPermissionPresenter presenter, RequestKeyPermissionMvpView view) {
            presenter.setView(view);
        }

        @Override
        protected void onPresenterCancel(RequestKeyPermissionPresenter presenter) {
            presenter.onCancel();
        }

        @Override
        protected void onCreateDialogView(View view, LayoutInflater layoutInflater) {
            buttonAllow = view.findViewById(R.id.button_allow);
            buttonCancel = view.findViewById(R.id.button_cancel);
        }

        @Override
        protected RequestKeyPermissionMvpView createMvpView(View view, LayoutInflater layoutInflater) {
            final TextView titleText = view.findViewById(R.id.select_identity_key_title);
            final TextView keyNameView = view.findViewById(R.id.key_list_item_name);
            final TextView keyEmailView = view.findViewById(R.id.key_list_item_email);
            final TextView keyCreationDateView = view.findViewById(R.id.key_list_item_creation);
            final ImageView iconClientApp = view.findViewById(R.id.icon_client_app);
            final View keyUnavailableWarning = view.findViewById(R.id.requested_key_unavailable_warning);

            return new RequestKeyPermissionMvpView() {
                @Override
                public void switchToLayoutRequestKeyChoice() {
                    keyUnavailableWarning.setVisibility(View.GONE);
                    buttonAllow.setEnabled(true);
                }

                @Override
                public void switchToLayoutNoSecret() {
                    keyUnavailableWarning.setVisibility(View.VISIBLE);
                    buttonAllow.setEnabled(false);
                }

                @Override
                public void displayKeyInfo(KeyInfoFormatter keyInfoFormatter) {
                    keyInfoFormatter.formatUserId(keyNameView, keyEmailView);
                    keyInfoFormatter.formatCreationDate(keyCreationDateView);
                }

                @Override
                public void finish() {
                    finishActivityWithPassthroughData();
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
