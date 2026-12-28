package org.sufficientlysecure.keychain.securitytoken;

import java.io.IOException;
import java.util.concurrent.atomic.AtomicReference;

import org.bouncycastle.util.encoders.Hex;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.Mockito;
import org.sufficientlysecure.keychain.KeychainTestRunner;
import org.sufficientlysecure.keychain.util.Passphrase;

import static org.mockito.Matchers.any;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@RunWith(KeychainTestRunner.class)
public class SecurityTokenConnectionPinTest {
    private static final byte[] PIN_BYTES = "123456".getBytes();

    private OpenPgpCommandApduFactory commandFactory;
    private SecurityTokenConnection connection;
    private CommandApdu verifyCommand;
    private AtomicReference<byte[]> capturedPin;

    @Before
    public void setUp() throws Exception {
        Transport transport = mock(Transport.class);
        commandFactory = mock(OpenPgpCommandApduFactory.class);
        connection = spy(new SecurityTokenConnection(transport, new Passphrase("123456"), commandFactory));
        OpenPgpCapabilities capabilities = OpenPgpCapabilities.fromBytes(Hex.decode(
                "6e81de4f10d27600012401020000060364311500005f520f0073000080000000000000000000007381b7c00af"
                        + "00000ff04c000ff00ffc106010800001103c206010800001103c306010800001103c407007f7f7f03"
                        + "0303c53c4ec5fee25c4e89654d58cad8492510a89d3c3d8468da7b24e15bfc624c6a792794f15b759"
                        + "9915f703aab55ed25424d60b17026b7b06c6ad4b9be30a3c63c000000000000000000000000000000"
                        + "000000000000000000000000000000000000000000000000000000000000000000000000000000000"
                        + "000000000cd0c59cd0f2a59cd0af059cd0c95"));
        connection.setConnectionCapabilities(capabilities);

        verifyCommand = mock(CommandApdu.class);
        capturedPin = new AtomicReference<>();
        when(commandFactory.createVerifyPw1ForOtherCommand(any(byte[].class))).thenAnswer(invocation -> {
            capturedPin.set(invocation.getArgument(0));
            return verifyCommand;
        });
        when(commandFactory.createVerifyPw1ForSignatureCommand(any(byte[].class))).thenReturn(verifyCommand);
        when(commandFactory.createVerifyPw3Command(any(byte[].class))).thenAnswer(invocation -> {
            capturedPin.set(invocation.getArgument(0));
            return verifyCommand;
        });
    }

    @Test
    public void pinBytesAreClearedAfterSuccessfulVerification() throws Exception {
        doReturn(ResponseApdu.fromBytes(Hex.decode("9000")))
                .when(connection).communicate(verifyCommand);

        connection.verifyPinForOther();

        Assert.assertArrayEquals(new byte[PIN_BYTES.length], capturedPin.get());
        verify(commandFactory, times(1)).createVerifyPw1ForOtherCommand(any(byte[].class));

        connection.verifyPinForOther();
        verify(commandFactory, times(1)).createVerifyPw1ForOtherCommand(any(byte[].class));
    }

    @Test
    public void pinBytesAreClearedWhenCommunicationFails() throws Exception {
        doThrow(new IOException("transport failed"))
                .when(connection).communicate(verifyCommand);

        try {
            connection.verifyPinForOther();
            Assert.fail("IOException expected");
        } catch (IOException expected) {
            Assert.assertEquals("transport failed", expected.getMessage());
        }

        Assert.assertEquals(PIN_BYTES.length, capturedPin.get().length);
        Assert.assertArrayEquals(new byte[PIN_BYTES.length], capturedPin.get());
    }

    @Test
    public void pinBytesAreClearedWhenCardRejectsPin() throws Exception {
        doReturn(ResponseApdu.fromBytes(Hex.decode("63c2")))
                .when(connection).communicate(verifyCommand);

        try {
            connection.verifyPinForOther();
            Assert.fail("CardException expected");
        } catch (CardException expected) {
            Assert.assertEquals("Bad PIN!", expected.getMessage());
            Assert.assertEquals((short) 0x63c2, expected.getResponseCode());
        }

        Assert.assertArrayEquals(new byte[PIN_BYTES.length], capturedPin.get());
    }

    @Test
    public void verifyAdminPinRejectsNullWithoutSendingCommand() throws Exception {
        try {
            connection.verifyAdminPin(null);
            Assert.fail("IllegalStateException expected");
        } catch (IllegalStateException expected) {
            Assert.assertEquals("Connection not initialized with Pin!", expected.getMessage());
        }

        verify(commandFactory, never()).createVerifyPw3Command(any(byte[].class));
    }

    @Test
    public void requireSuccessKeepsResponseStatusWordOnFailure() throws Exception {
        ResponseApdu success = ResponseApdu.fromBytes(Hex.decode("0102039000"));
        Assert.assertSame(success, SecurityTokenConnection.requireSuccess(success, "failed"));

        try {
            SecurityTokenConnection.requireSuccess(ResponseApdu.fromBytes(Hex.decode("6982")), "Bad PIN!");
            Assert.fail("CardException expected");
        } catch (CardException expected) {
            Assert.assertEquals("Bad PIN!", expected.getMessage());
            Assert.assertEquals((short) 0x6982, expected.getResponseCode());
        }
    }
}
