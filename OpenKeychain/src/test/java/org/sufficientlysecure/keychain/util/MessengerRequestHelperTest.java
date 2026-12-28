package org.sufficientlysecure.keychain.util;

import java.util.concurrent.atomic.AtomicReference;

import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.os.Message;
import android.os.Messenger;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.sufficientlysecure.keychain.KeychainTestRunner;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.mockito.Matchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;

@RunWith(KeychainTestRunner.class)
public class MessengerRequestHelperTest {
    private static final String MESSENGER_EXTRA = "reply_messenger";

    @Test
    public void sendAndWaitSendsMessengerAndReturnsReply() throws Exception {
        Context context = mock(Context.class);
        AtomicReference<Intent> capturedIntent = new AtomicReference<>();
        doAnswer(invocation -> {
            Intent intent = invocation.getArgument(0);
            capturedIntent.set(intent);
            Messenger messenger = intent.getParcelableExtra(MESSENGER_EXTRA);
            new Thread(() -> {
                try {
                    Thread.sleep(50);
                    Message response = Message.obtain();
                    response.what = 7;
                    Bundle data = new Bundle();
                    data.putString("value", "ok");
                    response.setData(data);
                    messenger.send(response);
                } catch (Exception ignored) {
                }
            }).start();
            return null;
        }).when(context).startService(any(Intent.class));

        Message response = MessengerRequestHelper.sendAndWait(
                context, new Intent("test.action"), MESSENGER_EXTRA, "test-thread", 1000);

        assertEquals(7, response.what);
        assertNotNull(response.getData());
        assertEquals("ok", response.getData().getString("value"));
        assertNotNull(capturedIntent.get());
        assertTrue(capturedIntent.get().hasExtra(MESSENGER_EXTRA));
    }

    @Test
    public void sendAndWaitReturnsEmptyMessageOnTimeout() throws Exception {
        Context context = mock(Context.class);
        AtomicReference<Messenger> messenger = new AtomicReference<>();
        doAnswer(invocation -> {
            Intent intent = invocation.getArgument(0);
            messenger.set(intent.getParcelableExtra(MESSENGER_EXTRA));
            return null;
        }).when(context).startService(any(Intent.class));

        Message response = MessengerRequestHelper.sendAndWait(
                context, new Intent("test.action"), MESSENGER_EXTRA, "timeout-thread", 50);

        assertEquals(0, response.what);
        assertNotNull(messenger.get());
        Message lateResponse = Message.obtain();
        lateResponse.what = 1;
        messenger.get().send(lateResponse);
        Thread.sleep(50);
    }
}
