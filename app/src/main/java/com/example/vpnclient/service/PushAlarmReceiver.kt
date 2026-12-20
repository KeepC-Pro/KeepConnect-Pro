package com.example.vpnclient.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.example.vpnclient.core.PushNotificationManager

class PushAlarmReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val appCtx = context.applicationContext
        // Delegate network work to JobScheduler immediately so onReceive returns in <5ms (prevents 10s BroadcastReceiver ANR)
        PushNotificationManager.scheduleBackgroundPolling(appCtx)
        PushNotificationManager.triggerImmediatePollJob(appCtx)
    }
}