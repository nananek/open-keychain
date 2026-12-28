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

package org.sufficientlysecure.keychain.util;

import java.util.Arrays;

public final class PassphraseValidator {
    public enum Result {
        OK,
        MISMATCH,
        EMPTY
    }

    private PassphraseValidator() {
    }

    public static boolean matches(char[] first, char[] second) {
        return Arrays.equals(first, second);
    }

    public static boolean matches(CharSequence first, CharSequence second) {
        if (first == null || second == null) {
            return first == second;
        }
        if (first.length() != second.length()) {
            return false;
        }
        for (int i = 0; i < first.length(); i++) {
            if (first.charAt(i) != second.charAt(i)) {
                return false;
            }
        }
        return true;
    }

    public static boolean isEmpty(char[] passphrase) {
        return passphrase == null || passphrase.length == 0;
    }

    /**
     * Validates a passphrase repetition, reporting a mismatch before an empty value
     * to preserve the existing dialog behavior.
     */
    public static Result validateRepeated(char[] passphrase, char[] repeatedPassphrase) {
        if (!matches(passphrase, repeatedPassphrase)) {
            return Result.MISMATCH;
        }
        if (isEmpty(passphrase)) {
            return Result.EMPTY;
        }
        return Result.OK;
    }

    /**
     * Validates a symmetric passphrase previously obtained from the mode fragment.
     * A null value represents a repetition mismatch reported by that fragment.
     */
    public static Result validateSymmetricPassphrase(Passphrase passphrase) {
        if (passphrase == null) {
            return Result.MISMATCH;
        }
        if (passphrase.isEmpty()) {
            return Result.EMPTY;
        }
        return Result.OK;
    }
}
