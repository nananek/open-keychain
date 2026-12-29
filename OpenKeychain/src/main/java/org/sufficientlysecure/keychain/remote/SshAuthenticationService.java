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

package org.sufficientlysecure.keychain.remote;


import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;

import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.os.Binder;
import android.os.IBinder;
import androidx.annotation.Nullable;

import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags;
import org.openintents.ssh.authentication.ISshAuthenticationService;
import org.openintents.ssh.authentication.SshAuthenticationApi;
import org.openintents.ssh.authentication.SshAuthenticationApiError;
import org.openintents.ssh.authentication.response.KeySelectionResponse;
import org.openintents.ssh.authentication.response.PublicKeyResponse;
import org.openintents.ssh.authentication.response.SigningResponse;
import org.openintents.ssh.authentication.response.SshPublicKeyResponse;
import org.sufficientlysecure.keychain.Constants;
import org.sufficientlysecure.keychain.daos.ApiAppDao;
import org.sufficientlysecure.keychain.daos.KeyRepository;
import org.sufficientlysecure.keychain.daos.KeyRepository.NotFoundException;
import org.sufficientlysecure.keychain.model.UnifiedKeyInfo;
import org.sufficientlysecure.keychain.operations.results.OperationResult.LogEntryParcel;
import org.sufficientlysecure.keychain.pgp.CanonicalizedPublicKey;
import org.sufficientlysecure.keychain.pgp.CanonicalizedPublicKeyRing;
import org.sufficientlysecure.keychain.pgp.CanonicalizedSecretKey.SecretKeyType;
import org.sufficientlysecure.keychain.pgp.CanonicalizedSecretKeyRing;
import org.sufficientlysecure.keychain.pgp.SshPublicKey;
import org.sufficientlysecure.keychain.pgp.exception.PgpGeneralException;
import org.sufficientlysecure.keychain.pgp.exception.PgpKeyNotFoundException;
import org.sufficientlysecure.keychain.remote.ApiPermissionHelper.PermissionResult;
import org.sufficientlysecure.keychain.remote.ApiRequirementsChecker.Result;
import org.sufficientlysecure.keychain.securitytoken.TokenKeyStore;
import org.sufficientlysecure.keychain.service.input.CryptoInputParcel;
import org.sufficientlysecure.keychain.service.input.RequiredInputParcel;
import org.sufficientlysecure.keychain.ssh.AuthenticationData;
import org.sufficientlysecure.keychain.ssh.AuthenticationOperation;
import org.sufficientlysecure.keychain.ssh.AuthenticationParcel;
import org.sufficientlysecure.keychain.ssh.AuthenticationResult;
import org.sufficientlysecure.keychain.ssh.signature.SshSignatureConverter;
import timber.log.Timber;


public class SshAuthenticationService extends Service {
    private ApiPermissionHelper mApiPermissionHelper;
    private KeyRepository mKeyRepository;
    private ApiPendingIntentFactory mApiPendingIntentFactory;
    private TokenKeyStore mTokenKeyStore;

    private static final List<Integer> SUPPORTED_VERSIONS = Collections.unmodifiableList(Collections.singletonList(1));
    private static final int INVALID_API_VERSION = -1;

    private static final int HASHALGORITHM_NONE = SshAuthenticationApiError.INVALID_HASH_ALGORITHM;

    @Override
    public void onCreate() {
        super.onCreate();
        mApiPermissionHelper = new ApiPermissionHelper(this, ApiAppDao.getInstance(this));
        mKeyRepository = KeyRepository.create(this);

        mApiPendingIntentFactory = new ApiPendingIntentFactory(getBaseContext());
        mTokenKeyStore = new TokenKeyStore(this);
    }

    private final ISshAuthenticationService.Stub mSSHAgent = new ISshAuthenticationService.Stub() {
        @Override
        public Intent execute(Intent intent) {
            return checkIntent(intent);
        }

    };

    @Override
    public IBinder onBind(Intent intent) {
        return mSSHAgent;
    }

    private Intent checkIntent(Intent intent) {
        Intent errorResult = checkRequirements(intent);
        if (errorResult == null) {
            return executeInternal(intent);
        } else {
            return errorResult;
        }
    }

    private Intent executeInternal(Intent intent) {
        switch (intent.getAction()) {
            case SshAuthenticationApi.ACTION_SIGN:
                return authenticate(intent);
            case SshAuthenticationApi.ACTION_SELECT_KEY:
                return getAuthenticationKey(intent);
            case SshAuthenticationApi.ACTION_GET_PUBLIC_KEY:
                return getAuthenticationPublicKey(intent, false);
            case SshAuthenticationApi.ACTION_GET_SSH_PUBLIC_KEY:
                return getAuthenticationPublicKey(intent, true);
            case SshAuthenticationApi.ACTION_GET_AUTH_KEYS:
                return getAuthenticationKeys(intent);
            default:
                return createErrorResult(SshAuthenticationApiError.UNKNOWN_ACTION, "Unknown action");
        }
    }

    private Intent authenticate(Intent data) {
        Intent errorIntent = checkForKeyId(data);
        if (errorIntent != null) {
            return errorIntent;
        }

        // EXTRA_KEY_ID may be either a master key id or an authentication subkey id.
        // For a master key id, keep using the effective authentication subkey for compatibility.
        long requestedKeyId = getKeyId(data);

        int hashAlgorithmTag = getHashAlgorithm(data);
        if (hashAlgorithmTag == HASHALGORITHM_NONE) {
            return createErrorResult(SshAuthenticationApiError.GENERIC_ERROR, "No valid hash algorithm!");
        }

        byte[] challenge = data.getByteArrayExtra(SshAuthenticationApi.EXTRA_CHALLENGE);
        if (challenge == null || challenge.length == 0) {
            return createErrorResult(SshAuthenticationApiError.GENERIC_ERROR, "No challenge given");
        }

        // carries the metadata necessary for authentication
        AuthenticationData.Builder authData = AuthenticationData.builder();

        AuthenticationKeyReference keyReference;
        long authSubKeyId;
        try {
            keyReference = resolveAuthenticationKeyReference(requestedKeyId);
            authSubKeyId = resolveAuthenticationSubKeyId(keyReference);
        } catch (NotFoundException e) {
            return createExceptionErrorResult(SshAuthenticationApiError.NO_SUCH_KEY,
                    "Key for master key id not found", e);
        } catch (PgpKeyNotFoundException e) {
            return createExceptionErrorResult(SshAuthenticationApiError.NO_AUTH_KEY,
                    "Key is not an authentication subkey", e);
        }

        long masterKeyId = keyReference.masterKeyId;
        try {
            CanonicalizedSecretKeyRing secretKeyRing =
                    mKeyRepository.getCanonicalizedSecretKeyRing(masterKeyId);
            if (secretKeyRing.getSecretKey(authSubKeyId) == null) {
                return createErrorResult(SshAuthenticationApiError.NO_AUTH_KEY,
                        "Authentication key not found in secret key ring");
            }
        } catch (NotFoundException e) {
            return createExceptionErrorResult(SshAuthenticationApiError.NO_AUTH_KEY,
                    "Secret key ring not found", e);
        }
        authData.setAuthenticationMasterKeyId(masterKeyId);
        authData.setAuthenticationSubKeyId(authSubKeyId);

        authData.setAllowedAuthenticationKeyIds(
                mApiPermissionHelper.getAllowedKeyIdsForCurrentCaller());

        authData.setHashAlgorithm(hashAlgorithmTag);

        String callingPackage = mApiPermissionHelper.getCurrentCallingPackage();
        int callingUid = Binder.getCallingUid();
        String action = data.getAction();
        long[] keyIds = new long[] { masterKeyId };
        CryptoInputParcelCacheService.Binding binding = new CryptoInputParcelCacheService.Binding(
                callingPackage, callingUid, action, keyIds, false);
        CryptoInputParcel inputParcel = CryptoInputHelper.getCryptoInputParcel(this, data, true, binding);

        AuthenticationParcel authParcel = AuthenticationParcel
                .createAuthenticationParcel(authData.build(), challenge);

        // execute authentication operation!
        AuthenticationOperation authOperation = new AuthenticationOperation(this, mKeyRepository);
        AuthenticationResult authResult = authOperation.execute(authData.build(), inputParcel, authParcel);

        if (authResult.isPending()) {
            RequiredInputParcel requiredInput = authResult.getRequiredInputParcel();
            PendingIntent pi = mApiPendingIntentFactory.requiredInputPi(data, requiredInput,
                    authResult.mCryptoInputParcel, callingPackage, callingUid, action, keyIds);
            // return PendingIntent to be executed by client
            return packagePendingIntent(pi);
        } else if (authResult.success()) {
            byte[] rawSignature = authResult.getSignature();
            byte[] sshSignature;
            long signingAuthSubKeyId = authSubKeyId;
            String tokenSerial = null;
            try {
                Long tokenSubKeyId = inputParcel.getSecurityTokenSubkeyId();
                if (tokenSubKeyId != null) {
                    signingAuthSubKeyId = tokenSubKeyId;
                }
                tokenSerial = getTokenSerial(signingAuthSubKeyId);
                CanonicalizedPublicKey signingKey = getPublicKey(masterKeyId, signingAuthSubKeyId);
                int authSubKeyAlgorithm = signingKey.getAlgorithm();
                String authSubKeyCurveOid = authSubKeyAlgorithm == PublicKeyAlgorithmTags.ECDSA
                        ? signingKey.getCurveOid() : null;
                switch (authSubKeyAlgorithm) {
                    case PublicKeyAlgorithmTags.EDDSA:
                        sshSignature = SshSignatureConverter.getSshSignatureEdDsa(rawSignature);
                        break;
                    case PublicKeyAlgorithmTags.RSA_SIGN:
                    case PublicKeyAlgorithmTags.RSA_GENERAL:
                        sshSignature = SshSignatureConverter.getSshSignatureRsa(rawSignature, hashAlgorithmTag);
                        break;
                    case PublicKeyAlgorithmTags.ECDSA:
                        sshSignature = SshSignatureConverter.getSshSignatureEcDsa(rawSignature, authSubKeyCurveOid);
                        break;
                    case PublicKeyAlgorithmTags.DSA:
                        sshSignature = SshSignatureConverter.getSshSignatureDsa(rawSignature);
                        break;
                    default:
                        throw new NoSuchAlgorithmException("Unknown algorithm");
                }
            } catch (NoSuchAlgorithmException e) {
                return createExceptionErrorResult(SshAuthenticationApiError.INTERNAL_ERROR,
                        "Error converting signature", e);
            } catch (NotFoundException e) {
                return createExceptionErrorResult(SshAuthenticationApiError.NO_SUCH_KEY,
                        "Signing key not found", e);
            }
            return createSigningResponseIntent(sshSignature, signingAuthSubKeyId, tokenSerial);
        } else {
            LogEntryParcel errorMsg = authResult.getLog().getLast();
            return createErrorResult(SshAuthenticationApiError.INTERNAL_ERROR, getString(errorMsg.mType.getMsgId()));
        }
    }

    static Intent createSigningResponseIntent(byte[] sshSignature, long signingAuthSubKeyId,
            @Nullable String tokenSerial) {
        Intent result = new SigningResponse(sshSignature).toIntent();
        result.putExtra(SshAuthenticationApi.EXTRA_SIGNING_KEY_ID,
                String.valueOf(signingAuthSubKeyId));
        if (tokenSerial != null && !tokenSerial.isEmpty()) {
            result.putExtra(SshAuthenticationApi.EXTRA_TOKEN_SERIAL, tokenSerial);
        }
        return result;
    }

    @Nullable
    private String getTokenSerial(long subKeyId) {
        try {
            return mTokenKeyStore.getSerialForSubKeyId(subKeyId);
        } catch (RuntimeException e) {
            Timber.w(e, "Failed to read token serial");
            return null;
        }
    }

    private Intent checkForKeyId(Intent data) {
        long authMasterKeyId = getKeyId(data);
        if (authMasterKeyId == Constants.key.none) {
            return createErrorResult(SshAuthenticationApiError.NO_KEY_ID,
                    "No key id in request");
        }
        return null;
    }

    private long getKeyId(Intent data) {
        String keyIdString = data.getStringExtra(SshAuthenticationApi.EXTRA_KEY_ID);
        long authMasterKeyId = Constants.key.none;
        if (keyIdString != null) {
            try {
                authMasterKeyId = Long.valueOf(keyIdString);
            } catch (NumberFormatException e) {
                return Constants.key.none;
            }
        }
        return authMasterKeyId;
    }

    private int getHashAlgorithm(Intent data) {
        int hashAlgorithm = data.getIntExtra(SshAuthenticationApi.EXTRA_HASH_ALGORITHM, HASHALGORITHM_NONE);

        switch (hashAlgorithm) {
            case SshAuthenticationApi.SHA1:
                return HashAlgorithmTags.SHA1;
            case SshAuthenticationApi.RIPEMD160:
                return HashAlgorithmTags.RIPEMD160;
            case SshAuthenticationApi.SHA224:
                return HashAlgorithmTags.SHA224;
            case SshAuthenticationApi.SHA256:
                return HashAlgorithmTags.SHA256;
            case SshAuthenticationApi.SHA384:
                return HashAlgorithmTags.SHA384;
            case SshAuthenticationApi.SHA512:
                return HashAlgorithmTags.SHA512;
            default:
                return HASHALGORITHM_NONE;
        }
    }

    // Public keys and descriptions are intentionally readable by registered API apps; allowedKeyIds
    // restricts signing, while authentication and key-selection calls expose public metadata only.
    private Intent getAuthenticationKey(Intent data) {
        long requestedKeyId = getKeyId(data);
        if (requestedKeyId != Constants.key.none) {
            String description;

            try {
                AuthenticationKeyReference keyReference = resolveAuthenticationKeyReference(requestedKeyId);
                long authSubKeyId = resolveAuthenticationSubKeyId(keyReference);
                description = getDescription(keyReference, authSubKeyId);
            } catch (NotFoundException e) {
                return createExceptionErrorResult(SshAuthenticationApiError.NO_SUCH_KEY,
                        "Could not create description", e);
            } catch (PgpKeyNotFoundException e) {
                return createExceptionErrorResult(SshAuthenticationApiError.NO_AUTH_KEY,
                        "Key is not an authentication subkey", e);
            }

            return new KeySelectionResponse(String.valueOf(requestedKeyId), description).toIntent();
        } else {
            return redirectToKeySelection(data);
        }
    }

    private Intent redirectToKeySelection(Intent data) {
        String currentPkg = mApiPermissionHelper.getCurrentCallingPackage();
        PendingIntent pi = mApiPendingIntentFactory.createSelectAuthenticationKeyIdPendingIntent(data, currentPkg);
        return packagePendingIntent(pi);
    }

    private Intent packagePendingIntent(PendingIntent pi) {
        Intent result = new Intent();
        result.putExtra(SshAuthenticationApi.EXTRA_RESULT_CODE,
                SshAuthenticationApi.RESULT_CODE_USER_INTERACTION_REQUIRED);
        result.putExtra(SshAuthenticationApi.EXTRA_PENDING_INTENT, pi);
        return result;
    }

    private Intent getAuthenticationPublicKey(Intent data, boolean asSshKey) {
        long requestedKeyId = getKeyId(data);
        if (requestedKeyId != Constants.key.none) {
            try {
                AuthenticationKeyReference keyReference = resolveAuthenticationKeyReference(requestedKeyId);
                long authSubKeyId = resolveAuthenticationSubKeyId(keyReference);
                if (asSshKey) {
                    return getSSHPublicKey(keyReference.masterKeyId, authSubKeyId);
                } else {
                    return getX509PublicKey(keyReference.masterKeyId, authSubKeyId);
                }
            } catch (KeyRepository.NotFoundException e) {
                return createExceptionErrorResult(SshAuthenticationApiError.NO_SUCH_KEY,
                        "Key for master key id not found", e);
            } catch (PgpKeyNotFoundException e) {
                return createExceptionErrorResult(SshAuthenticationApiError.NO_AUTH_KEY,
                        "Authentication key for master key id not found in keychain", e);
            } catch (NoSuchAlgorithmException e) {
                return createExceptionErrorResult(SshAuthenticationApiError.INVALID_ALGORITHM,
                        "Algorithm not supported", e);
            }
        } else {
            return createErrorResult(SshAuthenticationApiError.NO_KEY_ID,
                    "No key id in request");
        }
    }

    private Intent getAuthenticationKeys(Intent data) {
        Intent errorIntent = checkForKeyId(data);
        if (errorIntent != null) {
            return errorIntent;
        }

        long requestedKeyId = getKeyId(data);
        AuthenticationKeyReference keyReference;
        try {
            keyReference = resolveAuthenticationKeyReference(requestedKeyId);
        } catch (NotFoundException e) {
            return createExceptionErrorResult(SshAuthenticationApiError.NO_SUCH_KEY,
                    "Key for master key id not found", e);
        } catch (PgpKeyNotFoundException e) {
            return createExceptionErrorResult(SshAuthenticationApiError.NO_AUTH_KEY,
                    "Key is not an authentication subkey", e);
        }

        List<Long> authSubKeyIds;
        try {
            authSubKeyIds = listUsableAuthenticationSubKeyIds(keyReference.masterKeyId);
        } catch (NotFoundException e) {
            return createExceptionErrorResult(SshAuthenticationApiError.NO_SUCH_KEY,
                    "Key for master key id not found", e);
        }
        if (authSubKeyIds.isEmpty()) {
            return createErrorResult(SshAuthenticationApiError.NO_AUTH_KEY,
                    "No usable authentication subkey found");
        }

        String[] keyIds = new String[authSubKeyIds.size()];
        String[] keyDescriptions = new String[authSubKeyIds.size()];
        String[] keyTokenSerials = new String[authSubKeyIds.size()];
        try {
            for (int i = 0; i < authSubKeyIds.size(); i++) {
                long authSubKeyId = authSubKeyIds.get(i);
                keyIds[i] = String.valueOf(authSubKeyId);
                keyDescriptions[i] = getDescription(keyReference, authSubKeyId);
                String serial = getTokenSerial(authSubKeyId);
                keyTokenSerials[i] = serial != null ? serial : "";
            }
        } catch (NotFoundException e) {
            return createExceptionErrorResult(SshAuthenticationApiError.NO_SUCH_KEY,
                    "Could not create description", e);
        }

        Intent result = new Intent();
        result.putExtra(SshAuthenticationApi.EXTRA_RESULT_CODE, SshAuthenticationApi.RESULT_CODE_SUCCESS);
        result.putExtra(SshAuthenticationApi.EXTRA_KEY_IDS, keyIds);
        result.putExtra(SshAuthenticationApi.EXTRA_KEY_DESCRIPTIONS, keyDescriptions);
        result.putExtra(SshAuthenticationApi.EXTRA_KEY_TOKEN_SERIALS, keyTokenSerials);
        return result;
    }

    List<Long> listUsableAuthenticationSubKeyIds(long masterKeyId) throws NotFoundException {
        CanonicalizedPublicKeyRing publicKeyRing =
                mKeyRepository.getCanonicalizedPublicKeyRing(masterKeyId);
        if (publicKeyRing == null) {
            throw new NotFoundException("Key ring not found");
        }

        CanonicalizedSecretKeyRing secretKeyRing;
        try {
            secretKeyRing = mKeyRepository.getCanonicalizedSecretKeyRing(masterKeyId);
        } catch (NotFoundException e) {
            secretKeyRing = null;
        }

        List<CanonicalizedPublicKey> usableKeys = new ArrayList<>();
        for (CanonicalizedPublicKey publicKey : publicKeyRing.publicKeyIterator()) {
            if (publicKey.isMasterKey()) {
                continue;
            }
            if (getAuthenticationSubkeyUnusableReason(publicKeyRing, publicKey) != null) {
                continue;
            }
            long subKeyId = publicKey.getKeyId();
            if (secretKeyRing == null || secretKeyRing.getSecretKey(subKeyId) == null) {
                continue;
            }
            SecretKeyType secretKeyType;
            try {
                secretKeyType = mKeyRepository.getSecretKeyType(subKeyId);
            } catch (NotFoundException e) {
                continue;
            }
            if (secretKeyType == null || !secretKeyType.isUsable()) {
                continue;
            }
            usableKeys.add(publicKey);
        }
        if (usableKeys.isEmpty()) {
            return Collections.emptyList();
        }

        final Long effectiveAuthSubKeyId;
        try {
            effectiveAuthSubKeyId = mKeyRepository.getEffectiveAuthenticationKeyId(masterKeyId);
        } catch (NotFoundException e) {
            // Fall back to deterministic ordering below.
            Collections.sort(usableKeys, DETERMINISTIC_AUTH_KEY_ORDER);
            return toKeyIds(usableKeys);
        }

        Collections.sort(usableKeys, new Comparator<CanonicalizedPublicKey>() {
            @Override
            public int compare(CanonicalizedPublicKey first, CanonicalizedPublicKey second) {
                boolean firstIsEffective = first.getKeyId() == effectiveAuthSubKeyId;
                boolean secondIsEffective = second.getKeyId() == effectiveAuthSubKeyId;
                if (firstIsEffective != secondIsEffective) {
                    return firstIsEffective ? -1 : 1;
                }
                return DETERMINISTIC_AUTH_KEY_ORDER.compare(first, second);
            }
        });
        return toKeyIds(usableKeys);
    }

    private static List<Long> toKeyIds(List<CanonicalizedPublicKey> keys) {
        List<Long> keyIds = new ArrayList<>(keys.size());
        for (CanonicalizedPublicKey key : keys) {
            keyIds.add(key.getKeyId());
        }
        return keyIds;
    }

    private static final Comparator<CanonicalizedPublicKey> DETERMINISTIC_AUTH_KEY_ORDER =
            new Comparator<CanonicalizedPublicKey>() {
                @Override
                public int compare(CanonicalizedPublicKey first, CanonicalizedPublicKey second) {
                    int creationCompare = second.getCreationTime().compareTo(first.getCreationTime());
                    if (creationCompare != 0) {
                        return creationCompare;
                    }
                    long firstKeyId = first.getKeyId();
                    long secondKeyId = second.getKeyId();
                    if (secondKeyId < firstKeyId) {
                        return -1;
                    }
                    if (secondKeyId > firstKeyId) {
                        return 1;
                    }
                    return 0;
                }
            };

    private Intent getX509PublicKey(long masterKeyId, long authSubKeyId) throws KeyRepository.NotFoundException, PgpKeyNotFoundException, NoSuchAlgorithmException {
        byte[] encodedPublicKey;
        int algorithm;

        PublicKey publicKey;
        try {
            publicKey = getPublicKey(masterKeyId, authSubKeyId).getJcaPublicKey();
        } catch (PgpGeneralException e) { // this should probably never happen
            return createExceptionErrorResult(SshAuthenticationApiError.GENERIC_ERROR,
                    "Error converting public key", e);
        }

        encodedPublicKey = publicKey.getEncoded();
        algorithm = translateAlgorithm(publicKey.getAlgorithm());

        return new PublicKeyResponse(encodedPublicKey, algorithm).toIntent();
    }

    private int translateAlgorithm(String algorithm) throws NoSuchAlgorithmException {
        switch (algorithm) {
            case "RSA":
                return SshAuthenticationApi.RSA;
            case "ECDSA":
                return SshAuthenticationApi.ECDSA;
            case "EdDSA":
                return SshAuthenticationApi.EDDSA;
            case "DSA":
                return SshAuthenticationApi.DSA;
            default:
                throw new NoSuchAlgorithmException("Error matching key algorithm to API supported algorithm: "
                        + algorithm);
        }
    }

    private Intent getSSHPublicKey(long masterKeyId, long authSubKeyId) throws KeyRepository.NotFoundException {
        CanonicalizedPublicKey publicKey = getPublicKey(masterKeyId, authSubKeyId);

        SshPublicKey sshPublicKey = new SshPublicKey(publicKey);
        String sshPublicKeyBlob;
        try {
            sshPublicKeyBlob = sshPublicKey.getEncodedKey();
        } catch (PgpGeneralException | NoSuchAlgorithmException e) {
            return createExceptionErrorResult(SshAuthenticationApiError.GENERIC_ERROR,
                    "Error converting public key to SSH format", e);
        }

        return new SshPublicKeyResponse(sshPublicKeyBlob).toIntent();
    }

    private CanonicalizedPublicKey getPublicKey(long masterKeyId, long authSubKeyId) throws NotFoundException {
        CanonicalizedPublicKeyRing publicKeyRing =
                mKeyRepository.getCanonicalizedPublicKeyRing(masterKeyId);
        if (publicKeyRing == null) {
            throw new NotFoundException("Key ring not found");
        }
        CanonicalizedPublicKey publicKey = publicKeyRing.getPublicKey(authSubKeyId);
        if (publicKey == null) {
            throw new NotFoundException("Authentication key not found in key ring");
        }
        return publicKey;
    }

    private AuthenticationKeyReference resolveAuthenticationKeyReference(long requestedKeyId)
            throws NotFoundException, PgpKeyNotFoundException {
        Long masterKeyId = mKeyRepository.getMasterKeyIdBySubkeyId(requestedKeyId);
        if (masterKeyId != null && masterKeyId != Constants.key.none && masterKeyId != requestedKeyId) {
            CanonicalizedPublicKeyRing publicKeyRing =
                    mKeyRepository.getCanonicalizedPublicKeyRing(masterKeyId);
            if (publicKeyRing == null) {
                throw new NotFoundException("Key ring not found");
            }
            CanonicalizedPublicKey publicKey = publicKeyRing.getPublicKey(requestedKeyId);
            String unusableReason = getAuthenticationSubkeyUnusableReason(publicKeyRing, publicKey);
            if (unusableReason != null) {
                throw new PgpKeyNotFoundException(unusableReason);
            }
            return new AuthenticationKeyReference(masterKeyId, requestedKeyId);
        }
        return new AuthenticationKeyReference(requestedKeyId, null);
    }

    @Nullable
    private static String getAuthenticationSubkeyUnusableReason(CanonicalizedPublicKeyRing publicKeyRing,
            @Nullable CanonicalizedPublicKey publicKey) {
        if (publicKey == null || !publicKey.canAuthenticate()) {
            return "Key is not an authentication subkey";
        }
        if (publicKeyRing.isRevoked() || publicKeyRing.isExpired()
                || publicKey.isRevoked() || publicKey.isExpired()) {
            return "Authentication subkey is revoked or expired";
        }
        if (!publicKey.isValid() || !publicKey.isSecure()) {
            return "Authentication subkey is not valid or not secure";
        }
        return null;
    }

    private long resolveAuthenticationSubKeyId(AuthenticationKeyReference keyReference)
            throws NotFoundException {
        if (keyReference.authSubKeyId != null) {
            return keyReference.authSubKeyId;
        }
        return mKeyRepository.getEffectiveAuthenticationKeyId(keyReference.masterKeyId);
    }

    private String getDescription(AuthenticationKeyReference keyReference, long authSubKeyId)
            throws NotFoundException {
        UnifiedKeyInfo unifiedKeyInfo = mKeyRepository.getUnifiedKeyInfo(keyReference.masterKeyId);
        if (unifiedKeyInfo == null) {
            throw new NotFoundException("Key not found");
        }

        return unifiedKeyInfo.user_id() + " (" + Long.toHexString(authSubKeyId) + ")";
    }

    private static class AuthenticationKeyReference {
        final long masterKeyId;
        @Nullable
        final Long authSubKeyId;

        AuthenticationKeyReference(long masterKeyId, @Nullable Long authSubKeyId) {
            this.masterKeyId = masterKeyId;
            this.authSubKeyId = authSubKeyId;
        }
    }

    /**
     * @return null if basic requirements are met
     */
    private Intent checkRequirements(Intent data) {
        Result result = ApiRequirementsChecker.check(
                data,
                SshAuthenticationApi.EXTRA_API_VERSION,
                INVALID_API_VERSION,
                SUPPORTED_VERSIONS,
                "No parameter bundle",
                mApiPermissionHelper,
                true);
        if (!result.isOk()) {
            return createRequirementsErrorResult(result);
        }
        return null;
    }

    private Intent createRequirementsErrorResult(Result result) {
        switch (result.getFailure()) {
            case MISSING_PARAMETERS:
                return createErrorResult(SshAuthenticationApiError.GENERIC_ERROR,
                        result.getMissingParametersMessage());
            case INCOMPATIBLE_API_VERSION:
                return createErrorResult(SshAuthenticationApiError.INCOMPATIBLE_API_VERSIONS,
                        "Incompatible API versions:\n"
                                + "used : " + result.getUsedApiVersion() + "\n"
                                + "supported : " + result.getSupportedApiVersions());
            case PERMISSION_DENIED:
                return createPermissionResultIntent(result.getPermissionResult());
            default:
                throw new AssertionError("Unhandled failure: " + result.getFailure());
        }
    }

    private Intent createPermissionResultIntent(PermissionResult permissionResult) {
        if (permissionResult.requiresUserInteraction()) {
            Intent result = new Intent();
            result.putExtra(SshAuthenticationApi.EXTRA_RESULT_CODE,
                    SshAuthenticationApi.RESULT_CODE_USER_INTERACTION_REQUIRED);
            result.putExtra(SshAuthenticationApi.EXTRA_PENDING_INTENT,
                    permissionResult.getPendingIntent());
            return result;
        }
        Intent result = new Intent();
        result.putExtra(SshAuthenticationApi.EXTRA_ERROR,
                new SshAuthenticationApiError(SshAuthenticationApiError.GENERIC_ERROR,
                        permissionResult.getErrorMessage()));
        result.putExtra(SshAuthenticationApi.EXTRA_RESULT_CODE,
                SshAuthenticationApi.RESULT_CODE_ERROR);
        return result;
    }

    private Intent createErrorResult(int errorCode, String errorMessage) {
        Timber.e(errorMessage);
        Intent result = new Intent();
        result.putExtra(SshAuthenticationApi.EXTRA_ERROR, new SshAuthenticationApiError(errorCode, errorMessage));
        result.putExtra(SshAuthenticationApi.EXTRA_RESULT_CODE, SshAuthenticationApi.RESULT_CODE_ERROR);
        return result;
    }

    private Intent createExceptionErrorResult(int errorCode, String errorMessage, Exception e) {
        String message = errorMessage + " : " + e.getMessage();
        return createErrorResult(errorCode, message);
    }

}
