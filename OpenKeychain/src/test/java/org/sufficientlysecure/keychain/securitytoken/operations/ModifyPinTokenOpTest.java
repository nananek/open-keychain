package org.sufficientlysecure.keychain.securitytoken.operations;

import java.io.IOException;

import org.bouncycastle.util.encoders.Hex;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.sufficientlysecure.keychain.KeychainTestRunner;
import org.sufficientlysecure.keychain.securitytoken.CommandApdu;
import org.sufficientlysecure.keychain.securitytoken.OpenPgpCapabilities;
import org.sufficientlysecure.keychain.securitytoken.OpenPgpCommandApduFactory;
import org.sufficientlysecure.keychain.securitytoken.ResponseApdu;
import org.sufficientlysecure.keychain.securitytoken.SecurityTokenConnection;
import org.sufficientlysecure.keychain.util.Passphrase;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.fail;
import static org.mockito.Matchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@RunWith(KeychainTestRunner.class)
public class ModifyPinTokenOpTest {
    private SecurityTokenConnection connection;
    private OpenPgpCapabilities capabilities;
    private OpenPgpCommandApduFactory commandFactory;
    private CommandApdu resetPw1Command;

    @Before
    public void setUp() throws Exception {
        connection = mock(SecurityTokenConnection.class);
        capabilities = mock(OpenPgpCapabilities.class);
        when(capabilities.getPw1MaxLength()).thenReturn(12);
        when(capabilities.getPw3MaxLength()).thenReturn(127);
        when(connection.getOpenPgpCapabilities()).thenReturn(capabilities);

        commandFactory = mock(OpenPgpCommandApduFactory.class);
        when(connection.getCommandFactory()).thenReturn(commandFactory);
        resetPw1Command = mock(CommandApdu.class);
        when(commandFactory.createResetPw1Command(any(byte[].class))).thenReturn(resetPw1Command);
        when(connection.communicate(resetPw1Command))
                .thenReturn(ResponseApdu.fromBytes(Hex.decode("9000")));
    }

    @Test
    public void successfulPinChangeClearsCachedTokenPin() throws Exception {
        ModifyPinTokenOp op = ModifyPinTokenOp.create(connection, new Passphrase("12345678"));

        op.modifyPw1Pin("654321".getBytes());

        verify(connection).clearCachedTokenPin();
    }

    @Test
    public void pw1PinAtLengthBoundariesIsAccepted() throws Exception {
        ModifyPinTokenOp op = ModifyPinTokenOp.create(connection, new Passphrase("12345678"));

        op.modifyPw1Pin(new byte[6]);
        op.modifyPw1Pin(new byte[12]);
    }

    @Test
    public void pw1PinLongerThanPw1MaxLengthIsRejected() throws Exception {
        ModifyPinTokenOp op = ModifyPinTokenOp.create(connection, new Passphrase("12345678"));

        try {
            op.modifyPw1Pin(new byte[13]);
            fail("expected IOException");
        } catch (IOException e) {
            assertEquals("Invalid PIN length", e.getMessage());
        }

        verify(commandFactory, never()).createResetPw1Command(any(byte[].class));
    }

    @Test
    public void pw1PinShorterThanMinimumLengthIsRejected() throws Exception {
        ModifyPinTokenOp op = ModifyPinTokenOp.create(connection, new Passphrase("12345678"));

        try {
            op.modifyPw1Pin(new byte[5]);
            fail("expected IOException");
        } catch (IOException e) {
            assertEquals("Invalid PIN length", e.getMessage());
        }

        verify(commandFactory, never()).createResetPw1Command(any(byte[].class));
    }
}
