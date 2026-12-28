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

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;

import okhttp3.internal.Util;

abstract class LocalKeyStorage {
    private final File mKeyDirectory;
    private final String mKeyFormat;

    LocalKeyStorage(File keyDirectory, String keyFormat) {
        mKeyDirectory = keyDirectory;
        mKeyFormat = keyFormat;
    }

    private File getKeyFile(long masterKeyId) throws IOException {
        if (!mKeyDirectory.exists()) {
            mKeyDirectory.mkdir();
        }
        if (!mKeyDirectory.isDirectory()) {
            throw new IOException("Failed creating public key directory!");
        }

        String keyFilename = String.format(mKeyFormat, masterKeyId);
        return new File(mKeyDirectory, keyFilename);
    }

    void writeKey(long masterKeyId, byte[] encoded) throws IOException {
        File keyFile = getKeyFile(masterKeyId);

        FileOutputStream fileOutputStream = new FileOutputStream(keyFile);
        try {
            fileOutputStream.write(encoded);
        } finally {
            Util.closeQuietly(fileOutputStream);
        }
    }

    byte[] readKey(long masterKeyId) throws IOException {
        File keyFile = getKeyFile(masterKeyId);

        FileInputStream fileInputStream = null;
        try {
            fileInputStream = new FileInputStream(keyFile);
            return readIntoByteArray(fileInputStream);
        } catch (FileNotFoundException e) {
            return null;
        } finally {
            Util.closeQuietly(fileInputStream);
        }
    }

    private static byte[] readIntoByteArray(FileInputStream fileInputStream) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();

        byte[] buf = new byte[128];
        int bytesRead;
        while ((bytesRead = fileInputStream.read(buf)) != -1) {
            baos.write(buf, 0, bytesRead);
        }

        return baos.toByteArray();
    }

    void deleteKey(long masterKeyId) throws IOException {
        File keyFile = getKeyFile(masterKeyId);
        if (keyFile.exists()) {
            boolean deleteSuccess = keyFile.delete();
            if (!deleteSuccess) {
                throw new IOException("File exists, but could not be deleted!");
            }
        }
    }
}
