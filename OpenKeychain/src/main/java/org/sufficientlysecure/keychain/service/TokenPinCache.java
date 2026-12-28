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

package org.sufficientlysecure.keychain.service;


import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import android.os.Parcel;
import android.os.Parcelable;
import androidx.annotation.Nullable;
import org.bouncycastle.util.encoders.Hex;
import org.sufficientlysecure.keychain.util.Passphrase;


/**
 * In-memory PIN cache keyed by the security token AID. Token PINs are kept separately from
 * key-ring passphrases so a PIN can never be reused for another card or fall back to a
 * master-key-based passphrase entry.
 */
public final class TokenPinCache {
    public static final class Entry implements Parcelable {
        private final byte[] tokenAid;
        private final Passphrase passphrase;
        private final String label;

        Entry(byte[] tokenAid, Passphrase passphrase, String label) {
            this.tokenAid = tokenAid.clone();
            this.passphrase = passphrase;
            this.label = label;
        }

        private Entry(Parcel source) {
            tokenAid = source.createByteArray();
            passphrase = source.readParcelable(Passphrase.class.getClassLoader());
            label = source.readString();
        }

        public byte[] getTokenAid() {
            return tokenAid.clone();
        }

        public String getTokenAidKey() {
            return keyForAid(tokenAid);
        }

        public Passphrase getPassphrase() {
            return passphrase;
        }

        public String getLabel() {
            return label;
        }

        @Override
        public int describeContents() {
            return 0;
        }

        @Override
        public void writeToParcel(Parcel dest, int flags) {
            dest.writeByteArray(tokenAid);
            dest.writeParcelable(passphrase, flags);
            dest.writeString(label);
        }

        public static final Creator<Entry> CREATOR = new Creator<Entry>() {
            @Override
            public Entry createFromParcel(Parcel source) {
                return new Entry(source);
            }

            @Override
            public Entry[] newArray(int size) {
                return new Entry[size];
            }
        };
    }

    private final Map<String, Entry> entries = new LinkedHashMap<>();

    public static String keyForAid(byte[] tokenAid) {
        if (tokenAid == null) {
            throw new IllegalArgumentException("tokenAid must not be null");
        }
        return Hex.toHexString(tokenAid);
    }

    public static boolean sameToken(@Nullable byte[] first, @Nullable byte[] second) {
        return first != null && second != null && Arrays.equals(first, second);
    }

    public void put(byte[] tokenAid, Passphrase passphrase, String label) {
        entries.put(keyForAid(tokenAid), new Entry(tokenAid, passphrase, label));
    }

    @Nullable
    public Entry get(byte[] tokenAid) {
        if (tokenAid == null) {
            return null;
        }
        return entries.get(keyForAid(tokenAid));
    }

    @Nullable
    public Entry getByKey(String tokenAidKey) {
        return entries.get(tokenAidKey);
    }

    public void remove(byte[] tokenAid) {
        if (tokenAid != null) {
            entries.remove(keyForAid(tokenAid));
        }
    }

    public void removeByKey(String tokenAidKey) {
        entries.remove(tokenAidKey);
    }

    public void clear() {
        entries.clear();
    }

    public boolean isEmpty() {
        return entries.isEmpty();
    }

    public int size() {
        return entries.size();
    }

    public List<Entry> entries() {
        return new ArrayList<>(entries.values());
    }
}
