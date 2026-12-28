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

package org.sufficientlysecure.keychain.remote;


import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

import androidx.annotation.Nullable;


/**
 * Shared policy for API allowed-key checks.
 *
 * A null key collection means "no restriction" (all keys allowed), matching the operation input
 * semantics. A non-null collection allows only the listed master key IDs.
 */
public final class AllowedKeysPolicy {
    public enum DenialReason {
        KEY_NOT_ALLOWED
    }

    public static final class Decision {
        private static final Decision ALLOWED = new Decision(null);

        @Nullable
        private final DenialReason denialReason;

        private Decision(@Nullable DenialReason denialReason) {
            this.denialReason = denialReason;
        }

        public boolean isAllowed() {
            return denialReason == null;
        }

        @Nullable
        public DenialReason getDenialReason() {
            return denialReason;
        }
    }

    @Nullable
    private final Set<Long> allowedKeyIds;

    public AllowedKeysPolicy(@Nullable Collection<Long> allowedKeyIds) {
        this.allowedKeyIds = allowedKeyIds == null
                ? null
                : Collections.unmodifiableSet(new HashSet<>(allowedKeyIds));
    }

    public boolean hasRestrictions() {
        return allowedKeyIds != null;
    }

    public Decision check(long masterKeyId) {
        if (allowedKeyIds == null || allowedKeyIds.contains(masterKeyId)) {
            return Decision.ALLOWED;
        }
        return new Decision(DenialReason.KEY_NOT_ALLOWED);
    }

    public boolean isAllowed(long masterKeyId) {
        return check(masterKeyId).isAllowed();
    }

    @Nullable
    public Set<Long> getAllowedKeyIds() {
        return allowedKeyIds;
    }
}
