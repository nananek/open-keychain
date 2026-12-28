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


public class LocalSecretKeyStorage extends LocalKeyStorage {
    private static final String FORMAT_STR_SECRET_KEY = "0x%016x.sec";
    private static final String SECRET_KEYS_DIR_NAME = "secret_keys";


    public static LocalSecretKeyStorage getInstance(Context context) {
        File localSecretKeysDir = new File(context.getFilesDir(), SECRET_KEYS_DIR_NAME);
        return new LocalSecretKeyStorage(localSecretKeysDir);
    }

    private LocalSecretKeyStorage(File localSecretKeysDir) {
        super(localSecretKeysDir, FORMAT_STR_SECRET_KEY);
    }

    public void writeSecretKey(long masterKeyId, byte[] encoded) throws IOException {
        writeKey(masterKeyId, encoded);
    }

    byte[] readSecretKey(long masterKeyId) throws IOException {
        return readKey(masterKeyId);
    }

    void deleteSecretKey(long masterKeyId) throws IOException {
        deleteKey(masterKeyId);
    }
}
