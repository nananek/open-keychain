package org.sufficientlysecure.keychain.securitytoken.operations;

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

import static org.mockito.Matchers.any;
import static org.mockito.Mockito.mock;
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
}
