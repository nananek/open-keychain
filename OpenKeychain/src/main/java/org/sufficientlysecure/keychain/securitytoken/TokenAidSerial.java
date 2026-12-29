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

/**
 * Extracts the token serial number encoded in an OpenPGP card AID.
 */
public final class TokenAidSerial {
    private static final int AID_LENGTH = 16;
    private static final int SERIAL_OFFSET = 10;
    private static final int SERIAL_LENGTH = 4;
    private static final char[] HEX_DIGITS = "0123456789abcdef".toCharArray();

    private TokenAidSerial() {
    }

    @Nullable
    public static String fromAid(@Nullable byte[] aid) {
        if (aid == null || aid.length != AID_LENGTH) {
            return null;
        }
        boolean allZero = true;
        for (int i = SERIAL_OFFSET; i < SERIAL_OFFSET + SERIAL_LENGTH; i++) {
            if (aid[i] != 0) {
                allZero = false;
                break;
            }
        }
        if (allZero) {
            return null;
        }
        char[] serial = new char[SERIAL_LENGTH * 2];
        for (int i = 0; i < SERIAL_LENGTH; i++) {
            int value = aid[SERIAL_OFFSET + i] & 0xff;
            serial[i * 2] = HEX_DIGITS[value >>> 4];
            serial[i * 2 + 1] = HEX_DIGITS[value & 0x0f];
        }
        return new String(serial);
    }
}
