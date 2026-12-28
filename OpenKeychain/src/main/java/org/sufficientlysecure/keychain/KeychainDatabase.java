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

package org.sufficientlysecure.keychain;


import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;

import android.content.Context;

import androidx.sqlite.db.SupportSQLiteDatabase;
import androidx.sqlite.db.SupportSQLiteOpenHelper;
import androidx.sqlite.db.SupportSQLiteOpenHelper.Callback;
import androidx.sqlite.db.SupportSQLiteOpenHelper.Configuration;
import androidx.sqlite.db.framework.FrameworkSQLiteOpenHelperFactory;
import com.squareup.sqldelight.android.AndroidSqliteDriver;
import org.sufficientlysecure.keychain.model.CustomColumnAdapters;
import org.sufficientlysecure.keychain.util.Preferences;
import timber.log.Timber;


/**
 * SQLite Datatypes (from http://www.sqlite.org/datatype3.html)
 * - NULL. The value is a NULL value.
 * - INTEGER. The value is a signed integer, stored in 1, 2, 3, 4, 6, or 8 bytes depending on the
 * magnitude of the value.
 * - REAL. The value is a floating point value, stored as an 8-byte IEEE floating point number.
 * - TEXT. The value is a text string, stored using the database encoding (UTF-8, UTF-16BE or
 * UTF-16LE).
 * - BLOB. The value is a blob of data, stored exactly as it was input.
 */
public class KeychainDatabase {
    private static final String DATABASE_NAME = "openkeychain.db";
    private static final int DATABASE_VERSION = 36;
    private final SupportSQLiteOpenHelper supportSQLiteOpenHelper;
    private final Database sqldelightDatabase;

    private static KeychainDatabase sInstance;

    public static KeychainDatabase getInstance(Context context) {
        if (sInstance == null || Constants.IS_RUNNING_UNITTEST) {
            sInstance = new KeychainDatabase(context.getApplicationContext());
        }
        return sInstance;
    }

    private KeychainDatabase(Context context) {
        supportSQLiteOpenHelper =
                new FrameworkSQLiteOpenHelperFactory()
                        .create(Configuration.builder(context).name(DATABASE_NAME).callback(
                                new Callback(DATABASE_VERSION) {
                                    @Override
                                    public void onCreate(SupportSQLiteDatabase db) {
                                        KeychainDatabase.this.onCreate(db, context);
                                    }

                                    @Override
                                    public void onUpgrade(SupportSQLiteDatabase db, int oldVersion,
                                            int newVersion) {
                                        KeychainDatabase.this.onUpgrade(db, context, oldVersion,
                                                newVersion);
                                    }

                                    @Override
                                    public void onDowngrade(SupportSQLiteDatabase db,
                                            int oldVersion, int newVersion) {
                                        KeychainDatabase.this.onDowngrade();
                                    }

                                    @Override
                                    public void onOpen(SupportSQLiteDatabase db) {
                                        super.onOpen(db);
                                        if (!db.isReadOnly()) {
                                            // Enable foreign key constraints
                                            db.execSQL("PRAGMA foreign_keys=ON;");
                                        }
                                    }
                                }).build());
        AndroidSqliteDriver driver = new AndroidSqliteDriver(supportSQLiteOpenHelper);
        sqldelightDatabase = createSqlDelightDatabase(driver);
    }

    private static Database createSqlDelightDatabase(AndroidSqliteDriver driver) {
        return Database.Companion.invoke(driver,
                new Autocrypt_peers.Adapter(CustomColumnAdapters.DATE_ADAPTER,
                        CustomColumnAdapters.DATE_ADAPTER,
                        CustomColumnAdapters.DATE_ADAPTER,
                        CustomColumnAdapters.GOSSIP_ORIGIN_ADAPTER),
                new Certs.Adapter(CustomColumnAdapters.VERIFICATON_STATUS_ADAPTER),
                new Key_metadata.Adapter(CustomColumnAdapters.DATE_ADAPTER),
                new Keys.Adapter(CustomColumnAdapters.SECRET_KEY_TYPE_ADAPTER)
        );
    }

    public SupportSQLiteDatabase getReadableDatabase() {
        return supportSQLiteOpenHelper.getReadableDatabase();
    }

    public SupportSQLiteDatabase getWritableDatabase() {
        return supportSQLiteOpenHelper.getWritableDatabase();
    }

    public Database getSqlDelightDatabase() {
        return sqldelightDatabase;
    }

    @SuppressWarnings("deprecation") // using some sqldelight constants
    private void onCreate(SupportSQLiteDatabase db, Context context) {
        Timber.w("Creating database...");

        AndroidSqliteDriver sqlDriver = new AndroidSqliteDriver(db);
        Database.Companion.getSchema().create(sqlDriver);
        recreateDatabaseViews(db);

        db.execSQL("CREATE INDEX keys_by_rank ON keys (rank, master_key_id);");
        db.execSQL("CREATE INDEX uids_by_rank ON user_packets (rank, user_id, master_key_id);");
        db.execSQL("CREATE INDEX verified_certs ON certs (verified, master_key_id);");
        db.execSQL("CREATE INDEX uids_by_email ON user_packets (email);");

        Preferences.getPreferences(context).setKeySignaturesTableInitialized();
    }

    private void onUpgrade(SupportSQLiteDatabase db, Context context, int oldVersion,
            int newVersion) {
        Timber.d("Upgrading db from " + oldVersion + " to " + newVersion);
        if (oldVersion < 34) {
            throw new IllegalStateException("upgrades from older versions not supported");
        }
        switch (oldVersion) {
            case 34:
            case 35:
                // nothing
        }
        // recreate the unified key view on any upgrade
        recreateDatabaseViews(db);
    }

    private static void recreateDatabaseViews(SupportSQLiteDatabase db) {
        // View definitions live in the SQLDelight .sq files and are executed through the
        // generated view statements below, keeping the runtime schema and query types in sync.
        db.execSQL("DROP VIEW IF EXISTS uidStatus");
        db.execSQL("DROP VIEW IF EXISTS validMasterKeys");
        db.execSQL("DROP VIEW IF EXISTS unifiedKeyView");
        db.execSQL("DROP VIEW IF EXISTS validKeys");
        db.execSQL("DROP VIEW IF EXISTS autocryptKeyStatus");

        Database database = createSqlDelightDatabase(new AndroidSqliteDriver(db));
        database.getKeysQueries().validKeysView();
        database.getKeysQueries().validMasterKeysView();
        database.getKeysQueries().unifiedKeyView();
        database.getUserPacketsQueries().uidStatus();
        database.getAutocryptPeersQueries().autocryptKeyStatus();
    }

    private void onDowngrade() {
        // Downgrade is ok for the debug version, makes it easier to work with branches
        if (Constants.DEBUG) {
            return;
        }
        // NOTE: downgrading the database is explicitly not allowed to prevent
        // someone from exploiting old bugs to export the database
        throw new RuntimeException("Downgrading the database is not allowed!");
    }

    private static void copy(File in, File out) throws IOException {
        FileInputStream is = new FileInputStream(in);
        FileOutputStream os = new FileOutputStream(out);
        try {
            byte[] buf = new byte[512];
            while (is.available() > 0) {
                int count = is.read(buf, 0, 512);
                os.write(buf, 0, count);
            }
        } finally {
            is.close();
            os.close();
        }
    }

    public static void debugBackup(Context context, boolean restore) throws IOException {
        if (!Constants.DEBUG) {
            return;
        }

        File in;
        File out;
        if (restore) {
            in = context.getDatabasePath("debug_backup.db");
            out = context.getDatabasePath(DATABASE_NAME);
        } else {
            in = context.getDatabasePath(DATABASE_NAME);
            out = context.getDatabasePath("debug_backup.db");
            // noinspection ResultOfMethodCallIgnored - this is a pure debug feature, anyways
            out.createNewFile();
        }
        if (!in.canRead()) {
            throw new IOException("Cannot read " + in.getName());
        }
        if (!out.canWrite()) {
            throw new IOException("Cannot write " + out.getName());
        }
        copy(in, out);
    }

}
