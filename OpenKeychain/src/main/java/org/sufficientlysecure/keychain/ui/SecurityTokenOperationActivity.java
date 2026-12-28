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


import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Arrays;

import android.content.Intent;
import android.os.Bundle;

import org.sufficientlysecure.keychain.R;
import org.sufficientlysecure.keychain.pgp.CanonicalizedPublicKeyRing;
import org.sufficientlysecure.keychain.pgp.CanonicalizedSecretKey;
import org.sufficientlysecure.keychain.pgp.CanonicalizedSecretKeyRing;
import org.sufficientlysecure.keychain.pgp.exception.PgpGeneralException;
import org.sufficientlysecure.keychain.daos.KeyRepository;
import org.sufficientlysecure.keychain.securitytoken.SecurityTokenSubkeyMatcher;
import org.sufficientlysecure.keychain.securitytoken.operations.ModifyPinTokenOp;
import org.sufficientlysecure.keychain.securitytoken.SecurityTokenConnection;
import org.sufficientlysecure.keychain.securitytoken.SecurityTokenInfo;
import org.sufficientlysecure.keychain.securitytoken.operations.PsoDecryptTokenOp;
import org.sufficientlysecure.keychain.securitytoken.operations.SecurityTokenPsoSignTokenOp;
import org.sufficientlysecure.keychain.securitytoken.operations.SecurityTokenChangeKeyTokenOp;
import org.sufficientlysecure.keychain.securitytoken.operations.ResetAndWipeTokenOp;
import org.sufficientlysecure.keychain.service.PassphraseCacheService;
import org.sufficientlysecure.keychain.service.input.CryptoInputParcel;
import org.sufficientlysecure.keychain.service.input.RequiredInputParcel;
import org.sufficientlysecure.keychain.ssh.AuthenticationOperation;
import org.sufficientlysecure.keychain.ui.base.BaseSecurityTokenOperationActivity;
import org.sufficientlysecure.keychain.ui.util.KeyFormattingUtils;
import org.sufficientlysecure.keychain.util.Passphrase;


/**
 * This class provides a communication interface to OpenPGP applications on ISO SmartCard compliant
 * NFC devices.
 * For the full specs, see http://g10code.com/docs/openpgp-card-2.0.pdf
 */
public class SecurityTokenOperationActivity extends BaseSecurityTokenOperationActivity {

    public static final String TAG = "SecurityTokenOperationActivity";

    public static final String EXTRA_REQUIRED_INPUT = "required_input";
    public static final String EXTRA_CRYPTO_INPUT = "crypto_input";

    public static final String RESULT_CRYPTO_INPUT = "result_data";

    private RequiredInputParcel mRequiredInput;

    private CryptoInputParcel mInputParcel;
    private SecurityTokenInfo mResultTokenInfo;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        mInputParcel = getIntent().getParcelableExtra(EXTRA_CRYPTO_INPUT);

        Intent intent = getIntent();
        Bundle data = intent.getExtras();

        mRequiredInput = data.getParcelable(EXTRA_REQUIRED_INPUT);

        obtainPassphraseIfRequired();
    }

    @Override
    protected void onRetrySecurityTokenOperation() {
        obtainPassphraseIfRequired();
    }

    private void obtainPassphraseIfRequired() {
        // obtain passphrase for this subkey
        if (mRequiredInput.mType != RequiredInputParcel.RequiredInputType.SECURITY_TOKEN_MOVE_KEY_TO_CARD
                && mRequiredInput.mType != RequiredInputParcel.RequiredInputType.SECURITY_TOKEN_RESET_CARD) {
            obtainSecurityTokenPin(mRequiredInput);
            checkPinAvailability();
        } else {
            checkDeviceConnection();
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (REQUEST_CODE_PIN == requestCode) {
            checkPinAvailability();
        }
    }

    private void checkPinAvailability() {
        if (isSecurityTokenPinReadyForTap()) {
            checkDeviceConnection();
        }
    }

    @Override
    protected void onTokenPinRequired(byte[] tokenAid) {
        vAnimator.setDisplayedChild(0);
        super.onTokenPinRequired(tokenAid);
    }

    @Override
    protected void doSecurityTokenInBackground(SecurityTokenConnection stConnection) throws IOException {

        switch (mRequiredInput.mType) {
            case SECURITY_TOKEN_DECRYPT: {
                long tokenKeyId = KeyFormattingUtils.getKeyIdFromFingerprint(
                        stConnection.getOpenPgpCapabilities().getFingerprintEncrypt());
                tokenKeyId = matchTokenSubkey(tokenKeyId, SecurityTokenSubkeyMatcher.Usage.DECRYPT);

                KeyRepository keyRepository = KeyRepository.create(this);
                CanonicalizedPublicKeyRing publicKeyRing;
                try {
                    Long masterKeyId = keyRepository.getMasterKeyIdBySubkeyId(mRequiredInput.getMasterKeyId());
                    publicKeyRing = keyRepository.getCanonicalizedPublicKeyRing(masterKeyId);
                } catch (KeyRepository.NotFoundException e) {
                    throw new IOException("Couldn't find subkey for key to token operation.");
                }

                PsoDecryptTokenOp psoDecryptTokenOp = PsoDecryptTokenOp.create(stConnection);
                for (int i = 0; i < mRequiredInput.mInputData.length; i++) {
                    byte[] encryptedSessionKey = mRequiredInput.mInputData[i];
                    byte[] decryptedSessionKey = psoDecryptTokenOp
                            .verifyAndDecryptSessionKey(encryptedSessionKey, publicKeyRing.getPublicKey(tokenKeyId));
                    mInputParcel = mInputParcel.withCryptoData(encryptedSessionKey, decryptedSessionKey);
                }
                mInputParcel = mInputParcel.withSecurityTokenSubkeyId(tokenKeyId);
                break;
            }
            case SECURITY_TOKEN_SIGN: {
                long tokenKeyId = KeyFormattingUtils.getKeyIdFromFingerprint(
                        stConnection.getOpenPgpCapabilities().getFingerprintSign());
                tokenKeyId = matchTokenSubkey(tokenKeyId, SecurityTokenSubkeyMatcher.Usage.SIGN);

                mInputParcel = mInputParcel.withSignatureTime(mRequiredInput.mSignatureTime);

                SecurityTokenPsoSignTokenOp psoSignUseCase = SecurityTokenPsoSignTokenOp.create(stConnection);
                for (int i = 0; i < mRequiredInput.mInputData.length; i++) {
                    byte[] hash = mRequiredInput.mInputData[i];
                    int algo = mRequiredInput.mSignAlgos[i];
                    byte[] signedHash = psoSignUseCase.calculateSignature(hash, algo);
                    mInputParcel = mInputParcel.withCryptoData(hash, signedHash);
                }
                mInputParcel = mInputParcel.withSecurityTokenSubkeyId(tokenKeyId);
                break;
            }
            case SECURITY_TOKEN_AUTH: {
                long tokenKeyId = KeyFormattingUtils.getKeyIdFromFingerprint(
                        stConnection.getOpenPgpCapabilities().getFingerprintAuth());
                tokenKeyId = matchTokenSubkey(tokenKeyId, SecurityTokenSubkeyMatcher.Usage.AUTHENTICATE);

                CanonicalizedSecretKey tokenKey;
                try {
                    CanonicalizedSecretKeyRing secretKeyRing =
                            KeyRepository.create(this).getCanonicalizedSecretKeyRing(mRequiredInput.getMasterKeyId());
                    tokenKey = secretKeyRing.getSecretKey(tokenKeyId);
                } catch (KeyRepository.NotFoundException e) {
                    throw new IOException("Couldn't find subkey for key to token operation.", e);
                }

                byte[] authChallenge = mRequiredInput.getAuthChallenge();
                SecurityTokenPsoSignTokenOp psoSignUseCase = SecurityTokenPsoSignTokenOp.create(stConnection);
                for (int i = 0; i < mRequiredInput.mInputData.length; i++) {
                    byte[] hash = mRequiredInput.mInputData[i];
                    int algo = mRequiredInput.mSignAlgos[i];
                    byte[] signingInput = hash;
                    if (authChallenge != null) {
                        try {
                            signingInput = AuthenticationOperation.getAuthenticationSigningInput(
                                    tokenKey.getAlgorithm(), algo, authChallenge);
                        } catch (PgpGeneralException e) {
                            throw new IOException("Could not prepare authentication input", e);
                        }
                    }
                    byte[] signedHash = psoSignUseCase.calculateAuthenticationSignature(signingInput, algo);
                    mInputParcel = mInputParcel.withCryptoData(signingInput, signedHash);
                }
                mInputParcel = mInputParcel.withSecurityTokenSubkeyId(tokenKeyId);
                break;
            }
            case SECURITY_TOKEN_MOVE_KEY_TO_CARD: {
                Passphrase adminPin = new Passphrase("12345678");

                KeyRepository keyRepository =
                        KeyRepository.create(this);
                CanonicalizedSecretKeyRing secretKeyRing;
                try {
                    Long masterKeyId = keyRepository.getMasterKeyIdBySubkeyId(mRequiredInput.getMasterKeyId());
                    secretKeyRing = keyRepository.getCanonicalizedSecretKeyRing(masterKeyId);
                } catch (KeyRepository.NotFoundException e) {
                    throw new IOException("Couldn't find subkey for key to token operation.");
                }

                byte[] newPin = mRequiredInput.mInputData[0];
                byte[] newAdminPin = mRequiredInput.mInputData[1];

                for (int i = 2; i < mRequiredInput.mInputData.length; i++) {
                    byte[] subkeyBytes = mRequiredInput.mInputData[i];
                    ByteBuffer buf = ByteBuffer.wrap(subkeyBytes);
                    long subkeyId = buf.getLong();

                    CanonicalizedSecretKey key = secretKeyRing.getSecretKey(subkeyId);
                    byte[] tokenSerialNumber = Arrays.copyOf(stConnection.getOpenPgpCapabilities().getAid(), 16);

                    Passphrase passphrase;
                    try {
                        passphrase = PassphraseCacheService.getCachedPassphrase(this,
                                mRequiredInput.getMasterKeyId(), mRequiredInput.getSubKeyId());
                    } catch (PassphraseCacheService.KeyNotFoundException e) {
                        throw new IOException("Unable to get cached passphrase!");
                    }

                    SecurityTokenChangeKeyTokenOp putKeyUseCase = SecurityTokenChangeKeyTokenOp.create(stConnection);
                    putKeyUseCase.changeKey(key, passphrase, adminPin);

                    // TODO: Is this really used anywhere?
                    mInputParcel = mInputParcel.withCryptoData(subkeyBytes, tokenSerialNumber);
                }

                ModifyPinTokenOp.create(stConnection, adminPin).modifyPw1andPw3Pins(newPin, newAdminPin);

                SecurityTokenConnection.clearCachedConnections();

                break;
            }
            case SECURITY_TOKEN_RESET_CARD: {
                ResetAndWipeTokenOp.create(stConnection).resetAndWipeToken();
                mResultTokenInfo = stConnection.readTokenInfo();

                break;
            }
            default: {
                throw new AssertionError("Unhandled mRequiredInput.mType");
            }
        }

    }

    private long matchTokenSubkey(long tokenSubKeyId, SecurityTokenSubkeyMatcher.Usage usage)
            throws IOException {
        try {
            return SecurityTokenSubkeyMatcher.resolveTokenSubkey(KeyRepository.create(this),
                    mRequiredInput.getMasterKeyId(), mRequiredInput.getSubKeyId(), tokenSubKeyId, usage);
        } catch (IOException e) {
            throw new IOException(getString(R.string.error_wrong_security_token), e);
        }
    }

    @Override
    protected final void onSecurityTokenPostExecute(final SecurityTokenConnection stConnection) {
        handleResult(mInputParcel);

        showFinishedAndFinishWhenTokenRemoved(stConnection);
    }

    /**
     * Defines how the result of this activity is returned.
     * Is overwritten in RemoteSecurityTokenOperationActivity
     */
    protected void handleResult(CryptoInputParcel inputParcel) {
        Intent result = new Intent();
        // send back the CryptoInputParcel we received
        result.putExtra(RESULT_CRYPTO_INPUT, inputParcel);
        if (mResultTokenInfo != null) {
            result.putExtra(RESULT_TOKEN_INFO, mResultTokenInfo);
        }
        setResult(RESULT_OK, result);
    }

    @Override
    public void onSecurityTokenPinError(String error, SecurityTokenInfo tokeninfo) {
        onSecurityTokenError(error);
    }
}
