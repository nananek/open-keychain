/*
 * Copyright (C) 2026 Nekono Nana KAKKO KARI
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

package org.sufficientlysecure.keychain.operations;


import java.io.IOException;
import java.util.Collection;

import androidx.annotation.Nullable;

import org.sufficientlysecure.keychain.daos.KeyRepository;
import org.sufficientlysecure.keychain.operations.results.OperationResult.LogType;
import org.sufficientlysecure.keychain.operations.results.OperationResult.OperationLog;
import org.sufficientlysecure.keychain.pgp.CanonicalizedSecretKey;
import org.sufficientlysecure.keychain.pgp.CanonicalizedSecretKey.SecretKeyType;
import org.sufficientlysecure.keychain.pgp.CanonicalizedSecretKeyRing;
import org.sufficientlysecure.keychain.pgp.PassphraseCacheInterface;
import org.sufficientlysecure.keychain.pgp.exception.PgpGeneralException;
import org.sufficientlysecure.keychain.remote.AllowedKeysPolicy;
import org.sufficientlysecure.keychain.securitytoken.SecurityTokenSubkeyMatcher;
import org.sufficientlysecure.keychain.service.input.CryptoInputParcel;
import org.sufficientlysecure.keychain.service.input.RequiredInputParcel;
import org.sufficientlysecure.keychain.util.Passphrase;


/**
 * Shared secret-key lookup, gate checks and unlock flow for signature and SSH authentication
 * operations. Result construction and operation-specific log messages are supplied by the caller.
 */
public final class SecretKeyUnlockHelper {

    public enum KeyUsage {
        SIGN,
        AUTHENTICATE
    }

    public interface ResultAdapter<R> {
        R keyDisallowed(OperationLog log);

        R error(OperationLog log);

        R pending(OperationLog log, RequiredInputParcel requiredInput, CryptoInputParcel cryptoInput);
    }

    private interface PendingInputFactory {
        RequiredInputParcel create(long masterKeyId, long subKeyId);
    }

    public static final class Result<R> {
        @Nullable
        private final CanonicalizedSecretKey secretKey;
        @Nullable
        private final R result;

        private Result(@Nullable CanonicalizedSecretKey secretKey, @Nullable R result) {
            this.secretKey = secretKey;
            this.result = result;
        }

        static <R> Result<R> unlocked(CanonicalizedSecretKey secretKey) {
            return new Result<>(secretKey, null);
        }

        static <R> Result<R> finished(R result) {
            return new Result<>(null, result);
        }

        public boolean isSuccess() {
            return secretKey != null;
        }

        @Nullable
        public CanonicalizedSecretKey getSecretKey() {
            return secretKey;
        }

        @Nullable
        public R getResult() {
            return result;
        }
    }

    private static final class LogMessages {
        final LogType resolveSubkeyError;
        final LogType tokenSubkeyError;
        final LogType notFoundError;
        final LogType keyNotAllowed;
        final LogType revokedOrExpired;
        final LogType keyUnusable;
        final LogType pendingPassphrase;
        final LogType badPassphrase;
        final LogType unlockError;

        private LogMessages(LogType resolveSubkeyError, LogType tokenSubkeyError, LogType notFoundError,
                LogType keyNotAllowed, LogType revokedOrExpired, LogType keyUnusable,
                LogType pendingPassphrase, LogType badPassphrase, LogType unlockError) {
            this.resolveSubkeyError = resolveSubkeyError;
            this.tokenSubkeyError = tokenSubkeyError;
            this.notFoundError = notFoundError;
            this.keyNotAllowed = keyNotAllowed;
            this.revokedOrExpired = revokedOrExpired;
            this.keyUnusable = keyUnusable;
            this.pendingPassphrase = pendingPassphrase;
            this.badPassphrase = badPassphrase;
            this.unlockError = unlockError;
        }

        static LogMessages forSigning() {
            return new LogMessages(
                    LogType.MSG_PSE_ERROR_KEY_SIGN,
                    LogType.MSG_PSE_ERROR_KEY_SIGN,
                    LogType.MSG_PSE_ERROR_SIGN_KEY,
                    LogType.MSG_PSE_ERROR_KEY_NOT_ALLOWED,
                    LogType.MSG_PSE_ERROR_REVOKED_OR_EXPIRED,
                    LogType.MSG_PSE_ERROR_KEY_SIGN,
                    LogType.MSG_PSE_PENDING_PASSPHRASE,
                    LogType.MSG_PSE_ERROR_BAD_PASSPHRASE,
                    LogType.MSG_PSE_ERROR_UNLOCK);
        }

        static LogMessages forAuthentication() {
            return new LogMessages(
                    LogType.MSG_AUTH_ERROR_KEY_AUTH,
                    LogType.MSG_AUTH_ERROR_NFC,
                    LogType.MSG_AUTH_ERROR_KEY_AUTH,
                    LogType.MSG_AUTH_ERROR_KEY_NOT_ALLOWED,
                    LogType.MSG_AUTH_ERROR_REVOKED_OR_EXPIRED,
                    LogType.MSG_AUTH_ERROR_KEY_AUTH,
                    LogType.MSG_AUTH_PENDING_PASSPHRASE,
                    LogType.MSG_AUTH_ERROR_BAD_PASSPHRASE,
                    LogType.MSG_AUTH_ERROR_UNLOCK);
        }
    }

    private static final class Options {
        final KeyUsage usage;
        final boolean resolveTokenSubkeyBeforeKeyRing;
        final boolean validateSecureAndValid;
        final boolean reportMissingKey;
        final LogMessages logMessages;
        final PendingInputFactory pendingInputFactory;

        Options(KeyUsage usage, boolean resolveTokenSubkeyBeforeKeyRing,
                boolean validateSecureAndValid, boolean reportMissingKey,
                LogMessages logMessages, PendingInputFactory pendingInputFactory) {
            this.usage = usage;
            this.resolveTokenSubkeyBeforeKeyRing = resolveTokenSubkeyBeforeKeyRing;
            this.validateSecureAndValid = validateSecureAndValid;
            this.reportMissingKey = reportMissingKey;
            this.logMessages = logMessages;
            this.pendingInputFactory = pendingInputFactory;
        }
    }

    private SecretKeyUnlockHelper() {
    }

    public static <R> Result<R> unlockForSigning(
            KeyRepository keyRepository,
            PassphraseCacheInterface passphraseCache,
            CryptoInputParcel cryptoInput,
            OperationLog log,
            int indent,
            long masterKeyId,
            @Nullable Long subKeyId,
            @Nullable Long securityTokenSubkeyId,
            @Nullable Collection<Long> allowedKeyIds,
            ResultAdapter<R> resultAdapter) {
        Options options = new Options(
                KeyUsage.SIGN,
                true,
                false,
                false,
                LogMessages.forSigning(),
                (master, sub) -> RequiredInputParcel.createRequiredSignPassphrase(
                        master, sub, cryptoInput.getSignatureTime()));
        return unlock(keyRepository, passphraseCache, cryptoInput, log, indent,
                masterKeyId, subKeyId, securityTokenSubkeyId, allowedKeyIds, options, resultAdapter);
    }

    public static <R> Result<R> unlockForAuthentication(
            KeyRepository keyRepository,
            PassphraseCacheInterface passphraseCache,
            CryptoInputParcel cryptoInput,
            OperationLog log,
            int indent,
            long masterKeyId,
            @Nullable Long subKeyId,
            @Nullable Long securityTokenSubkeyId,
            @Nullable Collection<Long> allowedKeyIds,
            ResultAdapter<R> resultAdapter) {
        Options options = new Options(
                KeyUsage.AUTHENTICATE,
                false,
                true,
                true,
                LogMessages.forAuthentication(),
                RequiredInputParcel::createRequiredAuthenticationPassphrase);
        return unlock(keyRepository, passphraseCache, cryptoInput, log, indent,
                masterKeyId, subKeyId, securityTokenSubkeyId, allowedKeyIds, options, resultAdapter);
    }

    private static <R> Result<R> unlock(
            KeyRepository keyRepository,
            PassphraseCacheInterface passphraseCache,
            CryptoInputParcel cryptoInput,
            OperationLog log,
            int indent,
            long masterKeyId,
            @Nullable Long subKeyId,
            @Nullable Long securityTokenSubkeyId,
            @Nullable Collection<Long> allowedKeyIds,
            Options options,
            ResultAdapter<R> resultAdapter) {
        LogMessages messages = options.logMessages;
        Long resolvedSubKeyId = subKeyId;

        if (resolvedSubKeyId == null) {
            try {
                resolvedSubKeyId = resolveDefaultSubkeyId(keyRepository, options.usage, masterKeyId);
            } catch (KeyRepository.NotFoundException e) {
                log.add(messages.resolveSubkeyError, indent);
                return Result.finished(resultAdapter.error(log));
            }
        }

        try {
            if (securityTokenSubkeyId != null && options.resolveTokenSubkeyBeforeKeyRing) {
                resolvedSubKeyId = resolveTokenSubkey(keyRepository, masterKeyId, resolvedSubKeyId,
                        securityTokenSubkeyId, options.usage);
            }

            CanonicalizedSecretKeyRing keyRing = keyRepository.getCanonicalizedSecretKeyRing(masterKeyId);

            if (securityTokenSubkeyId != null && !options.resolveTokenSubkeyBeforeKeyRing) {
                resolvedSubKeyId = resolveTokenSubkey(keyRepository, masterKeyId, resolvedSubKeyId,
                        securityTokenSubkeyId, options.usage);
            }

            CanonicalizedSecretKey secretKey = keyRing.getSecretKey(resolvedSubKeyId);
            if (secretKey == null && options.reportMissingKey) {
                log.add(messages.keyUnusable, indent);
                return Result.finished(resultAdapter.error(log));
            }

            AllowedKeysPolicy.Decision accessDecision =
                    new AllowedKeysPolicy(allowedKeyIds).check(masterKeyId);
            if (!accessDecision.isAllowed()) {
                log.add(messages.keyNotAllowed, indent + 1);
                return Result.finished(resultAdapter.keyDisallowed(log));
            }

            if (keyRing.isExpired() || keyRing.isRevoked()
                    || secretKey.isExpired() || secretKey.isRevoked()) {
                log.add(messages.revokedOrExpired, indent);
                return Result.finished(resultAdapter.error(log));
            }

            // AuthenticationOperation applies the stricter validKeys gate; signing did not.
            if (options.validateSecureAndValid
                    && (!keyRing.isSecure() || !secretKey.isValid() || !secretKey.isSecure())) {
                log.add(messages.keyUnusable, indent);
                return Result.finished(resultAdapter.error(log));
            }

            boolean usable = options.usage == KeyUsage.SIGN
                    ? secretKey.canSign()
                    : secretKey.canAuthenticate();
            if (!usable) {
                log.add(messages.keyUnusable, indent);
                return Result.finished(resultAdapter.error(log));
            }

            SecretKeyType secretKeyType = keyRepository.getSecretKeyType(resolvedSubKeyId);
            switch (secretKeyType) {
                case DIVERT_TO_CARD:
                case PASSPHRASE_EMPTY: {
                    if (!secretKey.unlock(new Passphrase())) {
                        throw new AssertionError(
                                "PASSPHRASE_EMPTY/DIVERT_TO_CARD keyphrase not unlocked with empty passphrase."
                                        + " This is a programming error!");
                    }
                    break;
                }

                case PASSPHRASE: {
                    Passphrase localPassphrase = cryptoInput.getPassphrase();
                    if (localPassphrase == null) {
                        try {
                            localPassphrase = passphraseCache.getCachedPassphrase(
                                    masterKeyId, secretKey.getKeyId());
                        } catch (PassphraseCacheInterface.NoSecretKeyException ignored) {
                        }
                    }
                    if (localPassphrase == null) {
                        log.add(messages.pendingPassphrase, indent + 1);
                        RequiredInputParcel requiredInput = options.pendingInputFactory.create(
                                masterKeyId, secretKey.getKeyId());
                        return Result.finished(resultAdapter.pending(log, requiredInput, cryptoInput));
                    }
                    if (!secretKey.unlock(localPassphrase)) {
                        log.add(messages.badPassphrase, indent);
                        return Result.finished(resultAdapter.error(log));
                    }
                    break;
                }

                case GNU_DUMMY: {
                    log.add(messages.unlockError, indent);
                    return Result.finished(resultAdapter.error(log));
                }
                default: {
                    throw new AssertionError("Unhandled SecretKeyType! (should not happen)");
                }
            }

            return Result.unlocked(secretKey);
        } catch (KeyRepository.NotFoundException e) {
            log.add(messages.notFoundError, indent);
            return Result.finished(resultAdapter.error(log));
        } catch (IOException e) {
            log.add(messages.tokenSubkeyError, indent);
            return Result.finished(resultAdapter.error(log));
        } catch (PgpGeneralException e) {
            log.add(messages.unlockError, indent);
            return Result.finished(resultAdapter.error(log));
        }
    }

    private static long resolveDefaultSubkeyId(
            KeyRepository keyRepository, KeyUsage usage, long masterKeyId)
            throws KeyRepository.NotFoundException {
        if (usage == KeyUsage.SIGN) {
            return keyRepository.getSecretSignId(masterKeyId);
        }
        return keyRepository.getEffectiveAuthenticationKeyId(masterKeyId);
    }

    private static long resolveTokenSubkey(
            KeyRepository keyRepository,
            long masterKeyId,
            long subKeyId,
            long securityTokenSubkeyId,
            KeyUsage usage) throws IOException {
        SecurityTokenSubkeyMatcher.Usage tokenUsage = usage == KeyUsage.SIGN
                ? SecurityTokenSubkeyMatcher.Usage.SIGN
                : SecurityTokenSubkeyMatcher.Usage.AUTHENTICATE;
        return SecurityTokenSubkeyMatcher.resolveTokenSubkey(
                keyRepository, masterKeyId, subKeyId, securityTokenSubkeyId, tokenUsage);
    }
}
