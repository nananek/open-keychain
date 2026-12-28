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

package org.sufficientlysecure.keychain.remote.ui.dialog;


import java.util.List;

import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.widget.Button;
import android.widget.TextView;
import android.widget.Toast;

import androidx.fragment.app.DialogFragment;
import androidx.lifecycle.LiveData;
import androidx.lifecycle.ViewModel;
import androidx.lifecycle.ViewModelProviders;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;
import androidx.recyclerview.widget.RecyclerView.Adapter;

import com.mikepenz.materialdrawer.util.KeyboardUtil;
import org.sufficientlysecure.keychain.R;
import org.sufficientlysecure.keychain.daos.KeyRepository;
import org.sufficientlysecure.keychain.livedata.GenericLiveData;
import org.sufficientlysecure.keychain.model.UnifiedKeyInfo;
import org.sufficientlysecure.keychain.remote.ui.BaseRemoteActivity;
import org.sufficientlysecure.keychain.remote.ui.BaseRemoteDialogFragment;
import org.sufficientlysecure.keychain.remote.ui.dialog.RemoteDeduplicatePresenter.RemoteDeduplicateView;
import org.sufficientlysecure.keychain.ui.util.recyclerview.DividerItemDecoration;


public class RemoteDeduplicateActivity extends BaseRemoteActivity<RemoteDeduplicatePresenter> {
    public static final String EXTRA_PACKAGE_NAME = "package_name";
    public static final String EXTRA_DUPLICATE_EMAILS = "duplicate_emails";


    @Override
    protected RemoteDeduplicatePresenter createPresenter() {
        return new RemoteDeduplicatePresenter(getBaseContext(), this);
    }

    @Override
    protected DialogFragment createDialogFragment() {
        return new RemoteDeduplicateDialogFragment();
    }

    @Override
    protected void onCreateBeforeDialog(Bundle savedInstanceState) {
        KeyboardUtil.hideKeyboard(this);
    }

    @Override
    protected void setupPresenterFromIntent(Intent intent) {
        List<String> dupAddresses = intent.getStringArrayListExtra(EXTRA_DUPLICATE_EMAILS);
        String duplicateAddress = dupAddresses.get(0);
        String packageName = intent.getStringExtra(EXTRA_PACKAGE_NAME);

        DeduplicateViewModel viewModel = ViewModelProviders.of(this).get(DeduplicateViewModel.class);
        viewModel.setDuplicateAddress(duplicateAddress);
        viewModel.setPackageName(packageName);

        getPresenter().setupFromViewModel(viewModel);
    }

    public static class DeduplicateViewModel extends ViewModel {
        private String duplicateAddress;
        private LiveData<List<UnifiedKeyInfo>> keyInfoLiveData;
        private String packageName;

        public LiveData<List<UnifiedKeyInfo>> getKeyInfoLiveData(Context context) {
            if (keyInfoLiveData == null) {
                keyInfoLiveData = new GenericLiveData<>(context, () -> {
                    KeyRepository keyRepository = KeyRepository.create(context);
                    return keyRepository.getUnifiedKeyInfosByMailAddress(duplicateAddress);
                });
            }
            return keyInfoLiveData;
        }

        public void setDuplicateAddress(String duplicateAddress) {
            this.duplicateAddress = duplicateAddress;
        }

        public void setPackageName(String packageName) {
            this.packageName = packageName;
        }

        public String getPackageName() {
            return packageName;
        }

        public String getDuplicateAddress() {
            return duplicateAddress;
        }
    }

    public static class RemoteDeduplicateDialogFragment
            extends BaseRemoteDialogFragment<RemoteDeduplicatePresenter, RemoteDeduplicateView> {
        private Button buttonSelect;
        private Button buttonCancel;
        private RecyclerView keyChoiceList;

        @Override
        protected int getLayoutResource() {
            return R.layout.api_remote_deduplicate;
        }

        @Override
        protected RemoteDeduplicatePresenter getActivityPresenter() {
            return ((RemoteDeduplicateActivity) requireActivity()).getPresenter();
        }

        @Override
        protected void setPresenterView(RemoteDeduplicatePresenter presenter, RemoteDeduplicateView view) {
            presenter.setView(view);
        }

        @Override
        protected void onPresenterCancel(RemoteDeduplicatePresenter presenter) {
            presenter.onCancel();
        }

        @Override
        protected void onCreateDialogView(View view, LayoutInflater layoutInflater) {
            buttonSelect = view.findViewById(R.id.button_select);
            buttonCancel = view.findViewById(R.id.button_cancel);

            keyChoiceList = view.findViewById(R.id.duplicate_key_list);
            keyChoiceList.setLayoutManager(new LinearLayoutManager(requireActivity()));
            keyChoiceList.addItemDecoration(
                    new DividerItemDecoration(requireActivity(), DividerItemDecoration.VERTICAL_LIST, true));
        }

        @Override
        protected RemoteDeduplicateView createMvpView(View view, LayoutInflater layoutInflater) {
            final TextView addressText = view.findViewById(R.id.select_key_item_name);

            return new RemoteDeduplicateView() {
                @Override
                public void finish() {
                    finishActivityWithPassthroughData();
                }

                @Override
                public void finishAsCancelled() {
                    finishActivityAsCancelled();
                }

                @Override
                public void showNoSelectionError() {
                    Toast.makeText(getContext(), "No key selected!", Toast.LENGTH_SHORT).show();
                }

                @Override
                public void setAddressText(String text) {
                    addressText.setText(text);
                }

                @Override
                public void setKeyListAdapter(Adapter adapter) {
                    keyChoiceList.setAdapter(adapter);
                }
            };
        }

        @Override
        protected void setupListenersForPresenter() {
            buttonSelect.setOnClickListener(view -> presenter.onClickSelect());
            buttonCancel.setOnClickListener(view -> presenter.onClickCancel());
        }
    }

}
