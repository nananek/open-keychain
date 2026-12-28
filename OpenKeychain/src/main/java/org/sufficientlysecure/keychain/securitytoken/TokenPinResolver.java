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

package org.sufficientlysecure.keychain.securitytoken;


import androidx.annotation.Nullable;
import org.sufficientlysecure.keychain.service.TokenPinCache;
import org.sufficientlysecure.keychain.util.Passphrase;


/**
 * Resolves which PIN may be sent to a security token after its AID is known.
 */
public final class TokenPinResolver {
    public enum Status {
        PIN_AVAILABLE,
        PIN_REQUIRED
    }

    public static final class Decision {
        private final Status status;
        @Nullable
        private final Passphrase pin;
        private final boolean fromCache;

        private Decision(Status status, @Nullable Passphrase pin, boolean fromCache) {
            this.status = status;
            this.pin = pin;
            this.fromCache = fromCache;
        }

        public Status getStatus() {
            return status;
        }

        public boolean hasPin() {
            return status == Status.PIN_AVAILABLE;
        }

        @Nullable
        public Passphrase getPin() {
            return pin;
        }

        public boolean isFromCache() {
            return fromCache;
        }
    }

    private TokenPinResolver() {
    }

    /**
     * A PIN entered in the pre-tap dialog (no bound AID) or in a post-tap dialog for this AID
     * may be used once. A cached candidate may only be used when it is bound to the same AID.
     * Finally, a cache entry explicitly stored for this token AID may be used.
     */
    public static Decision resolve(byte[] tokenAid,
            @Nullable Passphrase candidatePin, @Nullable byte[] candidatePinTokenAid,
            boolean candidatePinFromCache,
            @Nullable Passphrase cachedPinForToken) {
        boolean candidateMatchesToken = candidatePin != null
                && (candidatePinTokenAid == null
                || TokenPinCache.sameToken(candidatePinTokenAid, tokenAid));
        if (candidateMatchesToken) {
            return new Decision(Status.PIN_AVAILABLE, candidatePin, candidatePinFromCache);
        }
        if (cachedPinForToken != null) {
            return new Decision(Status.PIN_AVAILABLE, cachedPinForToken, true);
        }
        return new Decision(Status.PIN_REQUIRED, null, false);
    }
}
