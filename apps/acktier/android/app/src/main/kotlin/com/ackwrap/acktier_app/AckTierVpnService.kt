package com.ackwrap.acktier_app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.system.OsConstants
import org.json.JSONObject
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

class AckTierVpnService : VpnService() {
    private val active = AtomicBoolean()
    private val main = Handler(Looper.getMainLooper())

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action != CONNECT) {
            stopSelf()
            return START_NOT_STICKY
        }
        if (!active.compareAndSet(false, true)) {
            MobileCore.starting = false
            return START_NOT_STICKY
        }
        try {
            val notice = notification()
            if (Build.VERSION.SDK_INT >= 34) {
                startForeground(NOTIFICATION_ID, notice, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            } else {
                startForeground(NOTIFICATION_ID, notice)
            }
        } catch (error: Exception) {
            fail(error)
            return START_NOT_STICKY
        }
        MobileCore.worker.execute {
            if (active.get()) {
                try {
                    MobileCore.call(this, "start")
                    monitor()
                } catch (error: Exception) {
                    fail(error)
                } finally {
                    MobileCore.starting = false
                }
            }
        }
        return START_NOT_STICKY
    }

    private fun monitor() {
        if (!active.get()) return
        try {
            val status = MobileCore.call(this, "status")
            if (status.optBoolean("pending") && !status.optBoolean("authorized")) {
                throw VpnFailure("daemon_enrollment_pending")
            }
            val config = status.optJSONObject("interface")
            if (config != null && !status.optBoolean("connected")) {
                installInterface(config, status.getInt("mtu"))
            }
        } catch (error: VpnFailure) {
            if (error.code != "vpn_routes_changed") fail(error)
        } catch (error: Exception) {
            fail(error)
        }
        if (active.get()) MobileCore.worker.schedule(::monitor, 1, TimeUnit.SECONDS)
    }

    private fun installInterface(config: JSONObject, mtu: Int) {
        if (!active.get()) return
        val builder = Builder()
            .setSession("AckTier")
            .setMtu(mtu)
            .setBlocking(false)
            .allowFamily(OsConstants.AF_INET)
            .allowFamily(OsConstants.AF_INET6)
            .addDisallowedApplication(packageName)
        for (family in listOf("ipv4", "ipv6")) {
            val address = config.optString(family)
            if (address.isNotEmpty()) {
                val (host, length) = address.split('/', limit = 2)
                builder.addAddress(host, length.toInt())
            }
        }
        config.optJSONArray("routes")?.let { routes ->
            for (index in 0 until routes.length()) {
                val (host, length) = routes.getString(index).split('/', limit = 2)
                builder.addRoute(host, length.toInt())
            }
        }
        val descriptor = builder.establish() ?: throw VpnFailure("vpn_permission_denied")
        descriptor.use {
            if (active.get()) {
                // The Go core duplicates the descriptor before this call returns.
                MobileCore.call(
                    this, "attach",
                    JSONObject().put("fd", it.fd).put("generation", config.getLong("generation")),
                )
            }
        }
    }

    private fun fail(error: Exception) {
        if (active.getAndSet(false)) {
            MobileCore.serviceFailure = error as? VpnFailure ?: VpnFailure("vpn_operation_failed", error.message)
            main.post { stopSelf() }
        }
    }

    override fun onRevoke() {
        active.set(false)
        MobileCore.serviceFailure = VpnFailure("vpn_permission_denied")
        main.post { stopSelf() }
    }

    override fun onDestroy() {
        active.set(false)
        MobileCore.starting = false
        MobileCore.worker.execute { runCatching { MobileCore.call(this, "stop") } }
        super.onDestroy()
    }

    @Suppress("DEPRECATION")
    private fun notification(): Notification {
        val builder = if (Build.VERSION.SDK_INT >= 26) {
            val channel = NotificationChannel(CHANNEL, getString(R.string.vpn_notification_channel), NotificationManager.IMPORTANCE_LOW)
            getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
            Notification.Builder(this, CHANNEL)
        } else {
            Notification.Builder(this)
        }
        val open = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE,
        )
        val stop = PendingIntent.getService(
            this, 0, Intent(this, AckTierVpnService::class.java).setAction(DISCONNECT), PendingIntent.FLAG_IMMUTABLE,
        )
        return builder.setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle(getString(R.string.vpn_notification_channel))
            .setContentText(getString(R.string.vpn_notification_description))
            .setContentIntent(open)
            .setOngoing(true)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, getString(R.string.vpn_disconnect), stop)
            .build()
    }

    internal companion object {
        const val CONNECT = "com.ackwrap.acktier_app.CONNECT_VPN"
        private const val DISCONNECT = "com.ackwrap.acktier_app.DISCONNECT_VPN"
        private const val CHANNEL = "acktier_vpn"
        private const val NOTIFICATION_ID = 41092
    }
}
