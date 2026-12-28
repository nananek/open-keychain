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

package org.sufficientlysecure.keychain.util;

import android.content.Context;
import android.content.Intent;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.Message;
import android.os.Messenger;

public final class MessengerRequestHelper {
    public static final long DEFAULT_TIMEOUT_MS = 3000;

    private MessengerRequestHelper() {
    }

    public static Message sendAndWait(Context context, Intent intent, String messengerExtraKey,
            String threadName, long timeoutMs) {
        final Object mutex = new Object();
        final Message returnMessage = Message.obtain();

        HandlerThread handlerThread = new HandlerThread(threadName);
        handlerThread.start();
        Handler returnHandler = new Handler(handlerThread.getLooper()) {
            @Override
            public void handleMessage(Message message) {
                returnMessage.what = message.what;
                returnMessage.copyFrom(message);
                synchronized (mutex) {
                    mutex.notify();
                }
                getLooper().quit();
            }
        };

        Messenger messenger = new Messenger(returnHandler);
        intent.putExtra(messengerExtraKey, messenger);
        context.startService(intent);

        // Wait on mutex until the service replies to handlerThread.
        synchronized (mutex) {
            try {
                mutex.wait(timeoutMs);
            } catch (InterruptedException e) {
                // don't care
            }
        }

        return returnMessage;
    }
}
