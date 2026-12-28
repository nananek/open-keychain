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

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.content.res.Resources;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.Drawable.ConstantState;
import android.os.Bundle;
import android.os.Parcelable;
import android.view.ContextThemeWrapper;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.PopupMenu;
import android.widget.TextView;
import android.widget.Toast;

import androidx.annotation.NonNull;
import androidx.core.content.res.ResourcesCompat;
import androidx.core.graphics.drawable.DrawableCompat;
import androidx.fragment.app.DialogFragment;
import androidx.lifecycle.LiveData;
import androidx.lifecycle.ViewModel;
import androidx.lifecycle.ViewModelProviders;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;
import androidx.transition.Fade;
import androidx.transition.Transition;
import androidx.transition.TransitionListenerAdapter;
import androidx.transition.TransitionManager;

import com.mikepenz.materialdrawer.util.KeyboardUtil;
import org.openintents.openpgp.util.OpenPgpApi;
import org.sufficientlysecure.keychain.R;
import org.sufficientlysecure.keychain.daos.KeyRepository;
import org.sufficientlysecure.keychain.livedata.GenericLiveData;
import org.sufficientlysecure.keychain.livedata.PgpKeyGenerationLiveData;
import org.sufficientlysecure.keychain.model.UnifiedKeyInfo;
import org.sufficientlysecure.keychain.operations.results.ImportKeyResult;
import org.sufficientlysecure.keychain.remote.ui.BaseRemoteActivity;
import org.sufficientlysecure.keychain.remote.ui.BaseRemoteDialogFragment;
import org.sufficientlysecure.keychain.remote.ui.dialog.RemoteSelectIdentityKeyPresenter.RemoteSelectIdentityKeyView;
import org.sufficientlysecure.keychain.service.ImportKeyringParcel;
import org.sufficientlysecure.keychain.ui.MainActivity;
import org.sufficientlysecure.keychain.ui.base.CryptoOperationHelper;
import org.sufficientlysecure.keychain.ui.base.CryptoOperationHelper.AbstractCallback;
import org.sufficientlysecure.keychain.ui.util.ThemeChanger;
import org.sufficientlysecure.keychain.ui.util.recyclerview.DividerItemDecoration;
import org.sufficientlysecure.keychain.ui.util.recyclerview.RecyclerItemClickListener;
import org.sufficientlysecure.keychain.ui.widget.ToolableViewAnimator;
import timber.log.Timber;


public class RemoteSelectIdKeyActivity extends BaseRemoteActivity<RemoteSelectIdentityKeyPresenter> {
    public static final String EXTRA_PACKAGE_NAME = "package_name";
    public static final String EXTRA_PACKAGE_SIGNATURE = "package_signature";
    public static final String EXTRA_USER_ID = "user_id";
    public static final String EXTRA_SHOW_AUTOCRYPT_HINT = "show_autocrypt_hint";


    private Parcelable currentlyImportingParcel;


    @Override
    protected RemoteSelectIdentityKeyPresenter createPresenter() {
        return new RemoteSelectIdentityKeyPresenter(getBaseContext(), this);
    }

    @Override
    protected DialogFragment createDialogFragment() {
        return new RemoteSelectIdentityKeyDialogFragment();
    }

    @Override
    protected void onCreateBeforeDialog(Bundle savedInstanceState) {
        KeyboardUtil.hideKeyboard(this);

        RemoteSelectIdViewModel viewModel = ViewModelProviders.of(this).get(RemoteSelectIdViewModel.class);

        Intent intent = getIntent();
        viewModel.rawUserId = intent.getStringExtra(EXTRA_USER_ID);
        viewModel.packageName = intent.getStringExtra(EXTRA_PACKAGE_NAME);
        viewModel.packageSignature = intent.getByteArrayExtra(EXTRA_PACKAGE_SIGNATURE);
        viewModel.clientHasAutocryptSetupMsg = intent.getBooleanExtra(EXTRA_SHOW_AUTOCRYPT_HINT, false);
    }

    @Override
    protected void setupPresenterFromIntent(Intent intent) {
        RemoteSelectIdViewModel viewModel = ViewModelProviders.of(this).get(RemoteSelectIdViewModel.class);
        getPresenter().setupFromViewModel(viewModel);
    }

    public static class RemoteSelectIdViewModel extends ViewModel {
        public String packageName;
        public byte[] packageSignature;
        public String rawUserId;
        public boolean clientHasAutocryptSetupMsg;

        public List<UnifiedKeyInfo> filteredKeyInfo;

        private LiveData<List<UnifiedKeyInfo>> keyInfo;
        private PgpKeyGenerationLiveData keyGenerationData;
        private boolean listAllKeys;

        public LiveData<List<UnifiedKeyInfo>> getSecretUnifiedKeyInfo(Context context) {
            if (keyInfo == null) {
                KeyRepository keyRepository = KeyRepository.create(context);
                keyInfo = new GenericLiveData<>(context, keyRepository::getAllUnifiedKeyInfoWithSecret);
            }
            return keyInfo;
        }

        public PgpKeyGenerationLiveData getKeyGenerationLiveData(Context context) {
            if (keyGenerationData == null) {
                keyGenerationData = new PgpKeyGenerationLiveData(context);
            }
            return keyGenerationData;
        }

        public boolean isListAllKeys() {
            return listAllKeys;
        }

        public void setListAllKeys(boolean listAllKeys) {
            this.listAllKeys = listAllKeys;
        }

    }

    public static class RemoteSelectIdentityKeyDialogFragment
            extends BaseRemoteDialogFragment<RemoteSelectIdentityKeyPresenter, RemoteSelectIdentityKeyView> {
        private RecyclerView keyChoiceList;
        private View buttonKeyListCancel;
        private View buttonNoKeysNew;
        private View buttonExplBack;
        private View buttonExplGotIt;
        private View buttonGenOkBack;
        private View buttonGenOkFinish;
        private View buttonNoKeysCancel;
        private View buttonNoKeysExisting;
        private View buttonKeyListOther;
        private View buttonOverflow;
        private View buttonGotoOpenKeychain;

        @Override
        protected int getLayoutResource() {
            return R.layout.api_select_identity_key;
        }

        @Override
        protected RemoteSelectIdentityKeyPresenter getActivityPresenter() {
            return ((RemoteSelectIdKeyActivity) requireActivity()).getPresenter();
        }

        @Override
        protected void setPresenterView(
                RemoteSelectIdentityKeyPresenter presenter, RemoteSelectIdentityKeyView view) {
            presenter.setView(view);
        }

        @Override
        protected void onPresenterCancel(RemoteSelectIdentityKeyPresenter presenter) {
            presenter.onDialogCancel();
        }

        @Override
        protected void onCreateDialogView(View view, LayoutInflater layoutInflater) {
            ViewGroup rootView = (ViewGroup) view;

            buttonOverflow = rootView.findViewById(R.id.overflow_menu);

            buttonKeyListCancel = rootView.findViewById(R.id.button_key_list_cancel);
            buttonKeyListOther = rootView.findViewById(R.id.button_key_list_other);

            buttonNoKeysNew = rootView.findViewById(R.id.button_no_keys_new);
            buttonNoKeysExisting = rootView.findViewById(R.id.button_no_keys_existing);
            buttonNoKeysCancel = rootView.findViewById(R.id.button_no_keys_cancel);

            buttonExplBack = rootView.findViewById(R.id.button_expl_back);
            buttonExplGotIt = rootView.findViewById(R.id.button_expl_got_it);

            buttonGenOkBack = rootView.findViewById(R.id.button_genok_back);
            buttonGenOkFinish = rootView.findViewById(R.id.button_genok_finish);

            buttonGotoOpenKeychain = rootView.findViewById(R.id.button_goto_openkeychain);

            keyChoiceList = rootView.findViewById(R.id.identity_key_list);
            keyChoiceList.setLayoutManager(new LinearLayoutManager(requireActivity()));
            keyChoiceList.addItemDecoration(
                    new DividerItemDecoration(requireActivity(), DividerItemDecoration.VERTICAL_LIST, true));
        }

        @Override
        protected RemoteSelectIdentityKeyView createMvpView(View view, LayoutInflater layoutInflater) {
            final ViewGroup rootView = (ViewGroup) view;
            // final ImageView iconClientApp = rootView.findViewById(R.id.icon_client_app);
            final DialogKeyChoiceAdapter keyChoiceAdapter = new DialogKeyChoiceAdapter(requireContext(), layoutInflater);
            final TextView titleText = rootView.findViewById(R.id.text_title_select_key);
            final TextView addressText = rootView.findViewById(R.id.text_user_id);
            final TextView autocryptHint = rootView.findViewById(R.id.key_import_autocrypt_hint);
            final ToolableViewAnimator layoutAnimator = rootView.findViewById(R.id.layout_animator);
            keyChoiceList.setAdapter(keyChoiceAdapter);

            return new RemoteSelectIdentityKeyView() {
                @Override
                public void finishAndReturn(long masterKeyId) {
                    Intent resultData = new Intent();
                    resultData.putExtra(OpenPgpApi.RESULT_SIGN_KEY_ID, masterKeyId);
                    finishActivityWithResult(resultData);
                }

                @Override
                public void finishAsCancelled() {
                    finishActivityAsCancelled();
                }

                @Override
                public void setTitleClientIconAndName(Drawable drawable, CharSequence name) {
                    titleText.setText(getString(R.string.title_select_key, name));
                    autocryptHint.setText(getString(R.string.key_import_text_autocrypt_setup_msg, name));
                    // iconClientApp.setImageDrawable(drawable);
                    setSelectionIcons(drawable);
                }

                @Override
                public void setShowAutocryptHint(boolean showAutocryptHint) {
                    autocryptHint.setVisibility(showAutocryptHint ? View.VISIBLE : View.GONE);
                }

                private void setSelectionIcons(Drawable drawable) {
                    ConstantState constantState = drawable.getConstantState();
                    if (constantState == null) {
                        return;
                    }

                    Resources resources = getResources();
                    Drawable iconSelected = constantState.newDrawable(resources);
                    Drawable iconUnselected = constantState.newDrawable(resources);
                    DrawableCompat.setTint(iconUnselected.mutate(), ResourcesCompat.getColor(resources, R.color.md_grey_600, null));

                    keyChoiceAdapter.setSelectionDrawables(iconSelected, iconUnselected);
                }

                @Override
                public void setAddressText(String text) {
                    addressText.setText(text);
                }

                @Override
                public void showLayoutEmpty() {
                    layoutAnimator.setDisplayedChildId(R.id.select_key_layout_empty);
                }

                @Override
                public void showLayoutSelectNoKeys() {
                    layoutAnimator.setDisplayedChildId(R.id.select_key_layout_no_keys);
                    buttonOverflow.setVisibility(View.GONE);
                }

                @Override
                public void showLayoutSelectKeyList() {
                    layoutAnimator.setDisplayedChildId(R.id.select_key_layout_key_list);
                    buttonOverflow.setVisibility(View.VISIBLE);
                }

                @Override
                public void showLayoutImportExplanation() {
                    layoutAnimator.setDisplayedChildId(R.id.select_key_layout_import_expl);
                    buttonOverflow.setVisibility(View.VISIBLE);
                }

                @Override
                public void showLayoutGenerateProgress() {
                    layoutAnimator.setDisplayedChildId(R.id.select_key_layout_generate_progress);
                    buttonOverflow.setVisibility(View.GONE);
                }

                @Override
                public void showLayoutGenerateOk() {
                    layoutAnimator.setDisplayedChildId(R.id.select_key_layout_generate_ok);
                    buttonOverflow.setVisibility(View.GONE);
                }

                @Override
                public void showLayoutGenerateSave() {
                    layoutAnimator.setDisplayedChildId(R.id.select_key_layout_generate_save);
                    buttonOverflow.setVisibility(View.GONE);
                }

                @Override
                public void setKeyListData(List<UnifiedKeyInfo> data) {
                    keyChoiceAdapter.setData(data);
                }

                @Override
                public void highlightKey(int position) {
                    Transition transition = new Fade().setDuration(450)
                            .addTarget(LinearLayout.class)
                            .addTarget(ImageView.class)
                            .addListener(new TransitionListenerAdapter() {
                                @Override
                                public void onTransitionEnd(@NonNull Transition transition) {
                                    presenter.onHighlightFinished();
                                }
                            });
                    TransitionManager.beginDelayedTransition(rootView, transition);

                    buttonKeyListOther.setVisibility(View.INVISIBLE);
                    buttonKeyListCancel.setVisibility(View.INVISIBLE);
                    keyChoiceAdapter.setActiveItem(position);
                }

                @Override
                public void showImportInternalError() {
                    Toast.makeText(getContext(), R.string.error_save_key_internal, Toast.LENGTH_LONG).show();
                }

                @Override
                public void launchImportOperation(ImportKeyringParcel importKeyringParcel) {
                    RemoteSelectIdKeyActivity activity = (RemoteSelectIdKeyActivity) getActivity();
                    if (activity == null) {
                        return;
                    }
                    activity.launchImportOperation(importKeyringParcel);
                }

                @Override
                public void displayOverflowMenu() {
                    ContextThemeWrapper theme = ThemeChanger.getDialogThemeWrapper(getActivity());
                    PopupMenu menu = new PopupMenu(theme, buttonOverflow);
                    menu.inflate(R.menu.select_identity_menu);
                    menu.setOnMenuItemClickListener(item -> {
                        presenter.onClickMenuListAllKeys();
                        return false;
                    });
                    menu.show();
                }

                @Override
                public void showOpenKeychainIntent() {
                    Activity activity = getActivity();
                    if (activity == null) {
                        return;
                    }

                    Intent intent = new Intent(activity.getApplicationContext(), MainActivity.class);
                    startActivity(intent);
                }
            };
        }

        @Override
        protected void setupListenersForPresenter() {
            buttonOverflow.setOnClickListener(view -> presenter.onClickOverflowMenu());

            buttonKeyListOther.setOnClickListener(view -> presenter.onClickKeyListOther());
            buttonKeyListCancel.setOnClickListener(view -> presenter.onClickKeyListCancel());

            buttonNoKeysNew.setOnClickListener(view -> presenter.onClickNoKeysGenerate());
            buttonNoKeysExisting.setOnClickListener(view -> presenter.onClickNoKeysExisting());
            buttonNoKeysCancel.setOnClickListener(view -> presenter.onClickNoKeysCancel());

            buttonExplBack.setOnClickListener(view -> presenter.onClickExplanationBack());
            buttonExplGotIt.setOnClickListener(view -> presenter.onClickExplanationGotIt());

            buttonGenOkBack.setOnClickListener(view -> presenter.onClickGenerateOkBack());
            buttonGenOkFinish.setOnClickListener(view -> presenter.onClickGenerateOkFinish());

            buttonGotoOpenKeychain.setOnClickListener(view -> presenter.onClickGoToOpenKeychain());

            keyChoiceList.addOnItemTouchListener(new RecyclerItemClickListener(getContext(),
                    (view, position) -> presenter.onKeyItemClick(position)));
        }
    }

    private void launchImportOperation(ImportKeyringParcel importKeyringParcel) {
        if (currentlyImportingParcel != null) {
            Timber.e("Starting import while already running? Inconsistent state!");
            return;
        }

        currentlyImportingParcel = importKeyringParcel;
        importOpHelper.cryptoOperation();
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        if (importOpHelper.handleActivityResult(requestCode, resultCode, data)) {
            return;
        }

        super.onActivityResult(requestCode, resultCode, data);
    }

    private CryptoOperationHelper<Parcelable, ImportKeyResult> importOpHelper =
            new CryptoOperationHelper<>(0, this,
                    new AbstractCallback<Parcelable, ImportKeyResult>() {
                        @Override
                        public Parcelable createOperationInput() {
                            return currentlyImportingParcel;
                        }

                        @Override
                        public void onCryptoOperationError(ImportKeyResult result) {
                            currentlyImportingParcel = null;
                            getPresenter().onImportOpError();
                        }

                        @Override
                        public void onCryptoOperationSuccess(ImportKeyResult result) {
                            currentlyImportingParcel = null;
                            getPresenter().onImportOpSuccess(result);
                        }
                    }, null);

}
