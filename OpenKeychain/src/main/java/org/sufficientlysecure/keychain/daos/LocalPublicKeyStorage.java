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

package org.sufficientlysecure.keychain.daos;


import java.io.File;
import java.io.IOException;

import android.content.Context;


class LocalPublicKeyStorage extends LocalKeyStorage {
    private static final String FORMAT_STR_PUBLIC_KEY = "0x%016x.pub";
    private static final String PUBLIC_KEYS_DIR_NAME = "public_keys";


    public static LocalPublicKeyStorage getInstance(Context context) {
        File localPublicKeysDir = new File(context.getFilesDir(), PUBLIC_KEYS_DIR_NAME);
        return new LocalPublicKeyStorage(localPublicKeysDir);
    }

    private LocalPublicKeyStorage(File localPublicKeysDir) {
        super(localPublicKeysDir, FORMAT_STR_PUBLIC_KEY);
    }

    void writePublicKey(long masterKeyId, byte[] encoded) throws IOException {
        writeKey(masterKeyId, encoded);
    }

    byte[] readPublicKey(long masterKeyId) throws IOException {
        return readKey(masterKeyId);
    }

    void deletePublicKey(long masterKeyId) throws IOException {
        deleteKey(masterKeyId);
    }
}
