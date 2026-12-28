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

import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.Set;

import android.content.Context;
import android.content.SharedPreferences;
import androidx.annotation.Nullable;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;
import org.sufficientlysecure.keychain.ui.util.KeyFormattingUtils;
import timber.log.Timber;

/**
 * Persistent mapping between security token serial numbers and subkey IDs learned from
 * OpenPGP card capabilities. Access is serialized because the stored JSON is read-modify-write.
 */
public class TokenKeyStore {
    static final String PREFERENCES_NAME = "token_key_store";
    private static final String KEY_SERIAL_TO_SUBKEY_IDS = "serial_to_subkey_ids";
    private static final Object LOCK = new Object();

    private final SharedPreferences mPreferences;

    public TokenKeyStore(Context context) {
        Context applicationContext = context.getApplicationContext();
        Context prefsContext = applicationContext != null ? applicationContext : context;
        mPreferences = prefsContext.getSharedPreferences(PREFERENCES_NAME, Context.MODE_PRIVATE);
    }

    public void recordTokenCapabilities(@Nullable OpenPgpCapabilities capabilities) {
        if (capabilities == null) {
            return;
        }
        try {
            recordTokenKeys(capabilities.getAid(),
                    capabilities.getFingerprintSign(),
                    capabilities.getFingerprintEncrypt(),
                    capabilities.getFingerprintAuth());
        } catch (RuntimeException e) {
            Timber.w(e, "Failed to record token key mapping");
        }
    }

    public void recordTokenKeys(@Nullable byte[] aid, @Nullable byte[] fingerprintSign,
            @Nullable byte[] fingerprintEncrypt, @Nullable byte[] fingerprintAuth) {
        String serial = TokenAidSerial.fromAid(aid);
        if (serial == null) {
            return;
        }
        Long signKeyId = getKeyIdFromFingerprint(fingerprintSign);
        Long encryptKeyId = getKeyIdFromFingerprint(fingerprintEncrypt);
        Long authKeyId = getKeyIdFromFingerprint(fingerprintAuth);
        if (signKeyId == null && encryptKeyId == null && authKeyId == null) {
            return;
        }
        synchronized (LOCK) {
            try {
                JSONObject mappings = loadMappings();
                JSONArray subKeyIds = mappings.optJSONArray(serial);
                if (subKeyIds == null) {
                    subKeyIds = new JSONArray();
                }
                addIfAbsent(subKeyIds, signKeyId);
                addIfAbsent(subKeyIds, encryptKeyId);
                addIfAbsent(subKeyIds, authKeyId);
                mappings.put(serial, subKeyIds);
                saveMappings(mappings);
            } catch (JSONException | RuntimeException e) {
                Timber.w(e, "Failed to record token key mapping");
            }
        }
    }

    public void recordMapping(@Nullable String serial, long subKeyId) {
        if (serial == null || serial.isEmpty()) {
            return;
        }
        synchronized (LOCK) {
            try {
                JSONObject mappings = loadMappings();
                JSONArray subKeyIds = mappings.optJSONArray(serial);
                if (subKeyIds == null) {
                    subKeyIds = new JSONArray();
                }
                addIfAbsent(subKeyIds, subKeyId);
                mappings.put(serial, subKeyIds);
                saveMappings(mappings);
            } catch (JSONException | RuntimeException e) {
                Timber.w(e, "Failed to record token key mapping");
            }
        }
    }

    @Nullable
    public String getSerialForSubKeyId(long subKeyId) {
        synchronized (LOCK) {
            JSONObject mappings = loadMappings();
            String target = Long.toString(subKeyId);
            Iterator<String> serials = mappings.keys();
            while (serials.hasNext()) {
                String serial = serials.next();
                JSONArray subKeyIds = mappings.optJSONArray(serial);
                if (subKeyIds == null) {
                    continue;
                }
                for (int i = 0; i < subKeyIds.length(); i++) {
                    if (target.equals(subKeyIds.optString(i))) {
                        return serial;
                    }
                }
            }
            return null;
        }
    }

    public Set<Long> getSubKeyIdsForSerial(@Nullable String serial) {
        if (serial == null || serial.isEmpty()) {
            return Collections.emptySet();
        }
        synchronized (LOCK) {
            JSONObject mappings = loadMappings();
            JSONArray subKeyIds = mappings.optJSONArray(serial);
            if (subKeyIds == null) {
                return Collections.emptySet();
            }
            Set<Long> result = new LinkedHashSet<>();
            for (int i = 0; i < subKeyIds.length(); i++) {
                try {
                    result.add(Long.parseLong(subKeyIds.optString(i)));
                } catch (NumberFormatException ignored) {
                    // ignore malformed entries
                }
            }
            return result;
        }
    }

    public void clear() {
        synchronized (LOCK) {
            try {
                mPreferences.edit().remove(KEY_SERIAL_TO_SUBKEY_IDS).apply();
            } catch (RuntimeException e) {
                Timber.w(e, "Failed to clear token key mapping");
            }
        }
    }

    @Nullable
    private static Long getKeyIdFromFingerprint(@Nullable byte[] fingerprint) {
        if (fingerprint == null || fingerprint.length != 20) {
            return null;
        }
        boolean allZero = true;
        for (byte b : fingerprint) {
            if (b != 0) {
                allZero = false;
                break;
            }
        }
        if (allZero) {
            return null;
        }
        try {
            return KeyFormattingUtils.getKeyIdFromFingerprint(fingerprint);
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static void addIfAbsent(JSONArray subKeyIds, @Nullable Long subKeyId) {
        if (subKeyId == null) {
            return;
        }
        String id = Long.toString(subKeyId);
        for (int i = 0; i < subKeyIds.length(); i++) {
            if (id.equals(subKeyIds.optString(i))) {
                return;
            }
        }
        subKeyIds.put(id);
    }

    private JSONObject loadMappings() {
        String raw = mPreferences.getString(KEY_SERIAL_TO_SUBKEY_IDS, null);
        if (raw == null || raw.isEmpty()) {
            return new JSONObject();
        }
        try {
            return new JSONObject(raw);
        } catch (JSONException e) {
            return new JSONObject();
        }
    }

    private void saveMappings(JSONObject mappings) {
        try {
            mPreferences.edit().putString(KEY_SERIAL_TO_SUBKEY_IDS, mappings.toString()).apply();
        } catch (RuntimeException e) {
            Timber.w(e, "Failed to persist token key mapping");
        }
    }
}
