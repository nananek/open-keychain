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


import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.security.Security;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.encoders.Hex;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.sufficientlysecure.keychain.KeychainTestRunner;


@RunWith(KeychainTestRunner.class)
public class SCP11bSecureMessagingTest {
    private static final byte[] S_ENC = Hex.decode("000102030405060708090a0b0c0d0e0f");
    private static final byte[] S_MAC = Hex.decode("101112131415161718191a1b1c1d1e1f");
    private static final byte[] S_RMAC = Hex.decode("202122232425262728292a2b2c2d2e2f");
    private static final byte[] RECEIPT = Hex.decode("303132333435363738393a3b3c3d3e3f");

    @BeforeClass
    public static void setUpOnce() {
        Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME);
        Security.insertProviderAt(new BouncyCastleProvider(), 1);
    }

    @Test
    public void encryptAndDecryptUseCounterBoundIvs() throws Exception {
        SCP11bSecureMessaging messaging = createMessaging();

        CommandApdu command = CommandApdu.create(0x00, 0x2a, 0x80, 0x86, new byte[]{ 0x01, 0x02, 0x03 });
        CommandApdu encrypted = messaging.encryptAndSign(command);

        Assert.assertEquals(
                "042a80861839c3c5d434a19a5e3def3f2ca65244ef184375dfb2abb4cc00",
                Hex.toHexString(encrypted.toBytes()));

        ResponseApdu response = ResponseApdu.fromBytes(Hex.decode(
                "04649f73d772875cb51535d36fe9817838778fe416bc100b9000"));
        ResponseApdu decrypted = messaging.verifyAndDecrypt(response);

        Assert.assertEquals("68656c6c6f9000", Hex.toHexString(decrypted.toBytes()));
    }

    private static SCP11bSecureMessaging createMessaging() throws Exception {
        Constructor<SCP11bSecureMessaging> constructor =
                SCP11bSecureMessaging.class.getDeclaredConstructor();
        constructor.setAccessible(true);
        SCP11bSecureMessaging messaging = constructor.newInstance();

        Method setKeys = SCP11bSecureMessaging.class.getDeclaredMethod(
                "setKeys", byte[].class, byte[].class, byte[].class, byte[].class);
        setKeys.setAccessible(true);
        setKeys.invoke(messaging, S_ENC, S_MAC, S_RMAC, RECEIPT);
        return messaging;
    }
}
