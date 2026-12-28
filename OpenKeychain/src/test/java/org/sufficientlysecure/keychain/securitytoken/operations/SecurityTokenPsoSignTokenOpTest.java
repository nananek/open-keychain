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

package org.sufficientlysecure.keychain.securitytoken.operations;


import java.util.Arrays;

import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.util.encoders.Hex;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.ArgumentCaptor;
import org.sufficientlysecure.keychain.KeychainTestRunner;
import org.sufficientlysecure.keychain.securitytoken.CardException;
import org.sufficientlysecure.keychain.securitytoken.CommandApdu;
import org.sufficientlysecure.keychain.securitytoken.OpenPgpCapabilities;
import org.sufficientlysecure.keychain.securitytoken.OpenPgpCommandApduFactory;
import org.sufficientlysecure.keychain.securitytoken.ResponseApdu;
import org.sufficientlysecure.keychain.securitytoken.RsaKeyFormat;
import org.sufficientlysecure.keychain.securitytoken.SecurityTokenConnection;

import static org.mockito.Matchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;


@RunWith(KeychainTestRunner.class)
public class SecurityTokenPsoSignTokenOpTest {
    private static final byte[] HASH = Hex.decode(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");

    private SecurityTokenConnection connection;
    private OpenPgpCapabilities capabilities;
    private OpenPgpCommandApduFactory commandFactory;
    private SecurityTokenPsoSignTokenOp op;

    @Before
    public void setUp() {
        connection = mock(SecurityTokenConnection.class);
        capabilities = mock(OpenPgpCapabilities.class);
        commandFactory = mock(OpenPgpCommandApduFactory.class);

        when(connection.getOpenPgpCapabilities()).thenReturn(capabilities);
        when(connection.getCommandFactory()).thenReturn(commandFactory);
        when(capabilities.getSignKeyFormat()).thenReturn(RsaKeyFormat.getInstanceDefault2048BitFormat());
        when(capabilities.getAuthKeyFormat()).thenReturn(RsaKeyFormat.getInstanceDefault2048BitFormat());

        op = SecurityTokenPsoSignTokenOp.create(connection);
    }

    @Test
    public void signatureOperationVerifiesPinForSignatureAndInvalidatesPw1() throws Exception {
        byte[] signature = rsaSignature(0x42);
        CommandApdu command = mock(CommandApdu.class);
        ArgumentCaptor<byte[]> commandData = ArgumentCaptor.forClass(byte[].class);
        when(commandFactory.createComputeDigitalSignatureCommand(commandData.capture())).thenReturn(command);
        when(connection.communicate(command)).thenReturn(responseWithData(signature));

        byte[] result = op.calculateSignature(HASH, HashAlgorithmTags.SHA256);

        Assert.assertArrayEquals(signature, result);
        Assert.assertArrayEquals(
                Hex.decode("3031300D060960864801650304020105000420" + Hex.toHexString(HASH)),
                commandData.getValue());
        verify(connection).verifyPinForSignature();
        verify(connection, never()).verifyPinForOther();
        verify(connection).invalidateSingleUsePw1();
    }

    @Test
    public void authenticationOperationVerifiesPinForOtherWithoutInvalidatingPw1() throws Exception {
        byte[] signature = rsaSignature(0x24);
        CommandApdu command = mock(CommandApdu.class);
        ArgumentCaptor<byte[]> commandData = ArgumentCaptor.forClass(byte[].class);
        when(commandFactory.createInternalAuthCommand(commandData.capture())).thenReturn(command);
        when(connection.communicate(command)).thenReturn(responseWithData(signature));

        byte[] result = op.calculateAuthenticationSignature(HASH, HashAlgorithmTags.SHA256);

        Assert.assertArrayEquals(signature, result);
        Assert.assertArrayEquals(
                Hex.decode("3031300D060960864801650304020105000420" + Hex.toHexString(HASH)),
                commandData.getValue());
        verify(connection).verifyPinForOther();
        verify(connection, never()).verifyPinForSignature();
        verify(connection, never()).invalidateSingleUsePw1();
    }

    @Test
    public void signatureOperationInvalidatesPw1OnCardError() throws Exception {
        CommandApdu command = mock(CommandApdu.class);
        when(commandFactory.createComputeDigitalSignatureCommand(any(byte[].class))).thenReturn(command);
        when(connection.communicate(command)).thenReturn(ResponseApdu.fromBytes(Hex.decode("6a80")));

        try {
            op.calculateSignature(HASH, HashAlgorithmTags.SHA256);
            Assert.fail("CardException expected");
        } catch (CardException expected) {
            Assert.assertEquals("Failed to sign", expected.getMessage());
            Assert.assertEquals((short) 0x6a80, expected.getResponseCode());
        }

        verify(connection).invalidateSingleUsePw1();
    }

    @Test
    public void authenticationOperationDoesNotInvalidatePw1OnCardError() throws Exception {
        CommandApdu command = mock(CommandApdu.class);
        when(commandFactory.createInternalAuthCommand(any(byte[].class))).thenReturn(command);
        when(connection.communicate(command)).thenReturn(ResponseApdu.fromBytes(Hex.decode("6a80")));

        try {
            op.calculateAuthenticationSignature(HASH, HashAlgorithmTags.SHA256);
            Assert.fail("CardException expected");
        } catch (CardException expected) {
            Assert.assertEquals("Failed to sign", expected.getMessage());
            Assert.assertEquals((short) 0x6a80, expected.getResponseCode());
        }

        verify(connection, never()).invalidateSingleUsePw1();
    }

    private static byte[] rsaSignature(int value) {
        byte[] signature = new byte[256];
        Arrays.fill(signature, (byte) value);
        return signature;
    }

    private static ResponseApdu responseWithData(byte[] data) {
        byte[] response = Arrays.copyOf(data, data.length + 2);
        response[data.length] = (byte) 0x90;
        response[data.length + 1] = 0x00;
        return ResponseApdu.fromBytes(response);
    }
}
