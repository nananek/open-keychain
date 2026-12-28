package org.sufficientlysecure.keychain.provider;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import android.content.Context;
import android.database.Cursor;
import androidx.sqlite.db.SupportSQLiteDatabase;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.shadows.ShadowLog;
import org.sufficientlysecure.keychain.KeychainDatabase;
import org.sufficientlysecure.keychain.KeychainTestRunner;
import org.sufficientlysecure.keychain.R;
import org.sufficientlysecure.keychain.daos.KeyRepository;
import org.sufficientlysecure.keychain.daos.KeyRepository.NotFoundException;
import org.sufficientlysecure.keychain.model.UnifiedKeyInfo;
import org.sufficientlysecure.keychain.pgp.CanonicalizedSecretKey.SecretKeyType;
import org.sufficientlysecure.keychain.ui.adapter.KeyChoiceAdapter;
import org.sufficientlysecure.keychain.ui.adapter.KeyChoiceAdapter.KeyPurpose;

@RunWith(KeychainTestRunner.class)
public class KeyValidityGateTest {
    private static final int SECRET_PASSPHRASE = SecretKeyType.PASSPHRASE.getNum();

    private Context context;
    private SupportSQLiteDatabase db;
    private KeyRepository keyRepository;
    private long nowSeconds;

    @Before
    public void setUp() {
        ShadowLog.stream = System.out;
        context = RuntimeEnvironment.getApplication();
        KeychainDatabase database = KeychainDatabase.getInstance(context);
        db = database.getWritableDatabase();
        db.execSQL("DELETE FROM certs");
        db.execSQL("DELETE FROM user_packets");
        db.execSQL("DELETE FROM keys");
        db.execSQL("DELETE FROM keyrings_public");
        keyRepository = KeyRepository.create(context);
        nowSeconds = System.currentTimeMillis() / 1000;
    }

    @Test
    public void authKeySelectionUsesValidKeysGateAndMatchesRuntimeLookup() throws Exception {
        long validMasterKeyId = 0x1000000000000001L;
        long validAuthSubkeyId = 0x2000000000000001L;
        insertKey(validMasterKeyId, validMasterKeyId, 0, false, SECRET_PASSPHRASE,
                false, true, null, nowSeconds - 100);
        insertKey(validMasterKeyId, validAuthSubkeyId, 1, true, SECRET_PASSPHRASE,
                false, true, null, nowSeconds - 100);
        insertUserId(validMasterKeyId, "Valid User");

        long revokedSubkeyMasterId = 0x1000000000000002L;
        insertKey(revokedSubkeyMasterId, revokedSubkeyMasterId, 0, false, SECRET_PASSPHRASE,
                false, true, null, nowSeconds - 100);
        insertKey(revokedSubkeyMasterId, 0x2000000000000002L, 1, true, SECRET_PASSPHRASE,
                true, true, null, nowSeconds - 100);
        insertUserId(revokedSubkeyMasterId, "Revoked Subkey");

        long expiredSubkeyMasterId = 0x1000000000000003L;
        insertKey(expiredSubkeyMasterId, expiredSubkeyMasterId, 0, false, SECRET_PASSPHRASE,
                false, true, null, nowSeconds - 100);
        insertKey(expiredSubkeyMasterId, 0x2000000000000003L, 1, true, SECRET_PASSPHRASE,
                false, true, nowSeconds - 10, nowSeconds - 100);
        insertUserId(expiredSubkeyMasterId, "Expired Subkey");

        long insecureSubkeyMasterId = 0x1000000000000004L;
        insertKey(insecureSubkeyMasterId, insecureSubkeyMasterId, 0, false, SECRET_PASSPHRASE,
                false, true, null, nowSeconds - 100);
        insertKey(insecureSubkeyMasterId, 0x2000000000000004L, 1, true, SECRET_PASSPHRASE,
                false, false, null, nowSeconds - 100);
        insertUserId(insecureSubkeyMasterId, "Insecure Subkey");

        long futureValidFromMasterId = 0x1000000000000005L;
        insertKey(futureValidFromMasterId, futureValidFromMasterId, 0, false, SECRET_PASSPHRASE,
                false, true, null, nowSeconds - 100);
        insertKey(futureValidFromMasterId, 0x2000000000000005L, 1, true, SECRET_PASSPHRASE,
                false, true, null, nowSeconds + 3600);
        insertUserId(futureValidFromMasterId, "Future Subkey");

        long noAuthCapabilityMasterId = 0x1000000000000006L;
        insertKey(noAuthCapabilityMasterId, noAuthCapabilityMasterId, 0, false, SECRET_PASSPHRASE,
                false, true, null, nowSeconds - 100);
        insertKey(noAuthCapabilityMasterId, 0x2000000000000006L, 1, false, SECRET_PASSPHRASE,
                false, true, null, nowSeconds - 100);
        insertUserId(noAuthCapabilityMasterId, "No Auth Capability");

        long revokedMasterId = 0x1000000000000007L;
        insertKey(revokedMasterId, revokedMasterId, 0, false, SECRET_PASSPHRASE,
                true, true, null, nowSeconds - 100);
        insertKey(revokedMasterId, 0x2000000000000007L, 1, true, SECRET_PASSPHRASE,
                false, true, null, nowSeconds - 100);
        insertUserId(revokedMasterId, "Revoked Master");

        long expiredMasterId = 0x1000000000000008L;
        insertKey(expiredMasterId, expiredMasterId, 0, false, SECRET_PASSPHRASE,
                false, true, nowSeconds - 10, nowSeconds - 100);
        insertKey(expiredMasterId, 0x2000000000000008L, 1, true, SECRET_PASSPHRASE,
                false, true, null, nowSeconds - 100);
        insertUserId(expiredMasterId, "Expired Master");

        long insecureMasterId = 0x1000000000000009L;
        insertKey(insecureMasterId, insecureMasterId, 0, false, SECRET_PASSPHRASE,
                false, false, null, nowSeconds - 100);
        insertKey(insecureMasterId, 0x2000000000000009L, 1, true, SECRET_PASSPHRASE,
                false, true, null, nowSeconds - 100);
        insertUserId(insecureMasterId, "Insecure Master");

        long futureValidFromMasterId2 = 0x100000000000000AL;
        insertKey(futureValidFromMasterId2, futureValidFromMasterId2, 0, false, SECRET_PASSPHRASE,
                false, true, null, nowSeconds + 3600);
        insertKey(futureValidFromMasterId2, 0x200000000000000AL, 1, true, SECRET_PASSPHRASE,
                false, true, null, nowSeconds - 100);
        insertUserId(futureValidFromMasterId2, "Future Master");

        List<UnifiedKeyInfo> selection = keyRepository.getAllUnifiedKeyInfoWithAuthKeySecret();
        List<Long> selectedIds = new ArrayList<>();
        for (UnifiedKeyInfo keyInfo : selection) {
            selectedIds.add(keyInfo.master_key_id());
        }

        Assert.assertEquals(Arrays.asList(validMasterKeyId), selectedIds);
        Assert.assertEquals(validAuthSubkeyId,
                keyRepository.getEffectiveAuthenticationKeyId(validMasterKeyId));

        for (long invalidMasterKeyId : Arrays.asList(
                revokedSubkeyMasterId, expiredSubkeyMasterId, insecureSubkeyMasterId,
                futureValidFromMasterId, noAuthCapabilityMasterId, revokedMasterId,
                expiredMasterId, insecureMasterId, futureValidFromMasterId2)) {
            Assert.assertThrows("invalid key must not be selectable for SSH auth: "
                            + Long.toHexString(invalidMasterKeyId),
                    NotFoundException.class,
                    () -> keyRepository.getEffectiveAuthenticationKeyId(invalidMasterKeyId));
        }
    }

    @Test
    public void runtimeViewsAreCreatedFromSqlDelightDefinitions() {
        Set<String> expectedViews = new HashSet<>(Arrays.asList(
                "unifiedKeyView", "validKeys", "uidStatus", "validMasterKeys", "autocryptKeyStatus"));
        Set<String> actualViews = new HashSet<>();
        String validKeysSql = null;

        try (Cursor cursor = db.query(
                "SELECT name, sql FROM sqlite_master WHERE type = 'view'")) {
            while (cursor.moveToNext()) {
                String name = cursor.getString(0);
                actualViews.add(name);
                if ("validKeys".equals(name)) {
                    validKeysSql = normalize(cursor.getString(1));
                }
            }
        }

        Assert.assertTrue("all SQLDelight views must be created: " + actualViews,
                actualViews.containsAll(expectedViews));
        Assert.assertNotNull(validKeysSql);
        Assert.assertTrue(validKeysSql.contains("is_revoked = 0"));
        Assert.assertTrue(validKeysSql.contains("is_secure = 1"));
        Assert.assertTrue(validKeysSql.contains(
                "expiry is null or expiry >= strftime('%s', 'now')"));
        Assert.assertTrue(validKeysSql.contains("validfrom <= strftime('%s', 'now')"));
    }

    @Test
    public void keyDisabledPredicateIsParameterizedByPurpose() {
        UnifiedKeyInfo usable = unifiedKeyInfo("usable", false, false, true, true, true, true);
        for (KeyPurpose purpose : KeyPurpose.values()) {
            Assert.assertNull(KeyChoiceAdapter.getDisabledString(usable, purpose));
            Assert.assertNull(KeyChoiceAdapter.createKeyDisabledPredicate(purpose)
                    .getDisabledString(usable));
        }

        UnifiedKeyInfo noEncrypt = unifiedKeyInfo("no-encrypt", false, false, true, false, true, true);
        Assert.assertEquals(Integer.valueOf(R.string.keychoice_cannot_encrypt),
                KeyChoiceAdapter.getDisabledString(noEncrypt, KeyPurpose.ENCRYPT));
        Assert.assertNull(KeyChoiceAdapter.getDisabledString(noEncrypt, KeyPurpose.SIGN));

        UnifiedKeyInfo noSign = unifiedKeyInfo("no-sign", false, false, true, true, false, true);
        Assert.assertEquals(Integer.valueOf(R.string.keychoice_cannot_sign),
                KeyChoiceAdapter.getDisabledString(noSign, KeyPurpose.SIGN));
        Assert.assertNull(KeyChoiceAdapter.getDisabledString(noSign, KeyPurpose.AUTHENTICATE));

        UnifiedKeyInfo noAuth = unifiedKeyInfo("no-auth", false, false, true, true, true, false);
        Assert.assertEquals(Integer.valueOf(R.string.keychoice_cannot_auth),
                KeyChoiceAdapter.getDisabledString(noAuth, KeyPurpose.AUTHENTICATE));

        UnifiedKeyInfo insecure = unifiedKeyInfo("insecure", false, false, false, true, true, true);
        Assert.assertEquals(Integer.valueOf(R.string.keychoice_insecure),
                KeyChoiceAdapter.getDisabledString(insecure, KeyPurpose.AUTHENTICATE));

        UnifiedKeyInfo revoked = unifiedKeyInfo("revoked", true, false, true, true, true, true);
        Assert.assertEquals(Integer.valueOf(R.string.keychoice_revoked),
                KeyChoiceAdapter.getDisabledString(revoked, KeyPurpose.AUTHENTICATE));

        UnifiedKeyInfo expired = unifiedKeyInfo("expired", false, true, true, true, true, true);
        Assert.assertEquals(Integer.valueOf(R.string.keychoice_expired),
                KeyChoiceAdapter.getDisabledString(expired, KeyPurpose.AUTHENTICATE));
    }

    private String normalize(String sql) {
        return sql.toLowerCase(Locale.ROOT).replaceAll("\\s+", " ").trim();
    }

    private void insertUserId(long masterKeyId, String userId) {
        db.execSQL("INSERT INTO user_packets (master_key_id, rank, type, user_id, name, email, comment, " +
                        "attribute_data, is_primary, is_revoked) VALUES (?, 0, NULL, ?, ?, ?, NULL, NULL, 1, 0)",
                new Object[]{masterKeyId, userId, userId, userId + "@example.com"});
    }

    private void insertKey(long masterKeyId, long keyId, int rank, boolean canAuthenticate,
            int secretType, boolean revoked, boolean secure, Long expiry, long validFrom) {
        db.execSQL("INSERT OR IGNORE INTO keyrings_public (master_key_id, key_ring_data) VALUES (?, NULL)",
                new Object[]{masterKeyId});
        db.execSQL("INSERT INTO keys (master_key_id, rank, key_id, key_size, key_curve_oid, algorithm, " +
                        "fingerprint, can_certify, can_sign, can_encrypt, can_authenticate, is_revoked, " +
                        "has_secret, is_secure, creation, expiry, validFrom) VALUES " +
                        "(?, ?, ?, 2048, NULL, 1, ?, 1, 1, 1, ?, ?, ?, ?, ?, ?, ?)",
                new Object[]{masterKeyId, rank, keyId, byteArrayFor(keyId), canAuthenticate ? 1 : 0,
                        revoked ? 1 : 0, secretType, secure ? 1 : 0, validFrom, expiry, validFrom});
    }

    private byte[] byteArrayFor(long keyId) {
        byte[] fingerprint = new byte[20];
        for (int i = 0; i < 8; i++) {
            fingerprint[19 - i] = (byte) (keyId >>> (8 * i));
        }
        return fingerprint;
    }

    private UnifiedKeyInfo unifiedKeyInfo(String userId, boolean revoked, boolean expired,
            boolean secure, boolean encrypt, boolean sign, boolean authenticate) {
        long expiry = expired ? nowSeconds - 10 : nowSeconds + 3600;
        return UnifiedKeyInfo.create(1L, new byte[20], 0L, userId, userId, userId + "@example.com",
                null, nowSeconds - 100, expiry, revoked, secure, true, null, false,
                true, encrypt, sign, authenticate, null, userId);
    }
}
