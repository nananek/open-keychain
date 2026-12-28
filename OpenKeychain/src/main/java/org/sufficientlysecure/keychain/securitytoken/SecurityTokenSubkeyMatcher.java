/*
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

package org.sufficientlysecure.keychain.securitytoken;

import java.io.IOException;

import org.sufficientlysecure.keychain.daos.KeyRepository;
import org.sufficientlysecure.keychain.daos.KeyRepository.NotFoundException;
import org.sufficientlysecure.keychain.pgp.CanonicalizedSecretKey;
import org.sufficientlysecure.keychain.pgp.CanonicalizedSecretKey.SecretKeyType;
import org.sufficientlysecure.keychain.pgp.CanonicalizedSecretKeyRing;

/**
 * Resolves the token subkey that will actually perform a security token operation.
 *
 * A key can be associated with multiple tokens, with a different subkey per token. The
 * operation initially requests one subkey, but the user may tap another token which holds a
 * different subkey of the same master key. Such a subkey is accepted only if it is a
 * divert-to-card key of the same master key and is allowed for the requested operation.
 */
public final class SecurityTokenSubkeyMatcher {

    public enum Usage {
        SIGN, DECRYPT, AUTHENTICATE
    }

    private SecurityTokenSubkeyMatcher() {
    }

    public static long resolveTokenSubkey(KeyRepository keyRepository, long masterKeyId,
            long requiredSubKeyId, long tokenSubKeyId, Usage usage) throws IOException {
        Long tokenMasterKeyId = keyRepository.getMasterKeyIdBySubkeyId(tokenSubKeyId);
        if (tokenMasterKeyId == null || tokenMasterKeyId != masterKeyId) {
            throw new IOException("Token key " + Long.toHexString(tokenSubKeyId)
                    + " does not belong to master key " + Long.toHexString(masterKeyId));
        }
        if (requiredSubKeyId == masterKeyId && tokenSubKeyId != requiredSubKeyId) {
            throw new IOException("Master key operation requires token key "
                    + Long.toHexString(requiredSubKeyId));
        }

        SecretKeyType tokenSecretKeyType;
        try {
            tokenSecretKeyType = keyRepository.getSecretKeyType(tokenSubKeyId);
        } catch (NotFoundException e) {
            throw new IOException("Token key not found in key repository", e);
        }
        if (tokenSecretKeyType != SecretKeyType.DIVERT_TO_CARD) {
            throw new IOException("Token key " + Long.toHexString(tokenSubKeyId)
                    + " is not a divert-to-card key");
        }

        CanonicalizedSecretKeyRing secretKeyRing;
        try {
            secretKeyRing = keyRepository.getCanonicalizedSecretKeyRing(masterKeyId);
        } catch (NotFoundException e) {
            throw new IOException("Secret key ring not found for master key", e);
        }
        if (secretKeyRing.isExpired() || secretKeyRing.isRevoked()) {
            throw new IOException("Secret key ring is expired or revoked");
        }

        CanonicalizedSecretKey tokenKey = null;
        for (CanonicalizedSecretKey candidate : secretKeyRing.secretKeyIterator()) {
            if (candidate.getKeyId() == tokenSubKeyId) {
                tokenKey = candidate;
                break;
            }
        }
        if (tokenKey == null) {
            throw new IOException("Token key not found in secret key ring");
        }
        if (tokenKey.isExpired() || tokenKey.isRevoked()) {
            throw new IOException("Token key is expired or revoked");
        }
        if (!tokenKey.isValid() || !tokenKey.isSecure()) {
            throw new IOException("Token key is not valid or not secure");
        }

        boolean allowedForUsage;
        switch (usage) {
            case SIGN:
                allowedForUsage = tokenKey.canSign();
                break;
            case DECRYPT:
                allowedForUsage = tokenKey.canEncrypt();
                break;
            case AUTHENTICATE:
                allowedForUsage = tokenKey.canAuthenticate();
                break;
            default:
                allowedForUsage = false;
                break;
        }
        if (!allowedForUsage) {
            throw new IOException("Token key " + Long.toHexString(tokenSubKeyId)
                    + " is not allowed for " + usage);
        }

        return tokenSubKeyId;
    }
}
