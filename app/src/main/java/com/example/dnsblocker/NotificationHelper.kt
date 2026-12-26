package com.example.dnsblocker

import android.annotation.SuppressLint
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager as SystemNotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat

class NotificationHelper(private val context: Context) {

    private val systemManager: SystemNotificationManager =
        context.getSystemService(Context.NOTIFICATION_SERVICE) as SystemNotificationManager

    fun ensureChannel() {
        val channel = NotificationChannel(
            CHANNEL_ID,
            context.getString(R.string.notification_channel_name),
            SystemNotificationManager.IMPORTANCE_LOW
        ).apply {
            description = context.getString(R.string.notification_channel_desc)
            setShowBadge(false)
            enableLights(false)
            enableVibration(false)
        }
        systemManager.createNotificationChannel(channel)
    }

    fun buildVpnNotification(
        statusText: String,
        isActive: Boolean
    ): Notification {
        val openIntent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val contentPendingIntent = PendingIntent.getActivity(
            context,
            REQ_OPEN_UI,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val stopIntent = Intent(context, AdBlockVpnService::class.java).apply {
            action = AdBlockVpnService.ACTION_STOP
        }
        val stopPendingIntent = PendingIntent.getService(
            context,
            REQ_STOP_VPN,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val title = if (isActive) {
            context.getString(R.string.notification_title_active)
        } else {
            context.getString(R.string.notification_title_connecting)
        }

        return NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle(title)
            .setContentText(statusText)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setContentIntent(contentPendingIntent)
            .addAction(
                R.drawable.ic_power,
                context.getString(R.string.notification_action_stop),
                stopPendingIntent
            )
            .build()
    }

    @SuppressLint("MissingPermission")
    fun updateNotification(statusText: String, isActive: Boolean) {
        try {
            systemManager.notify(NOTIFICATION_ID, buildVpnNotification(statusText, isActive))
        } catch (_: SecurityException) {
            // POST_NOTIFICATIONS may be revoked on Android 13+; foreground service remains valid.
        }
    }

    companion object {
        const val CHANNEL_ID = "dns_blocker_status"
        const val NOTIFICATION_ID = 1001
        private const val REQ_OPEN_UI = 10
        private const val REQ_STOP_VPN = 11
    }
}
