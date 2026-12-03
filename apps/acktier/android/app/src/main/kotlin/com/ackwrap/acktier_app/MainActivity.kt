package com.ackwrap.acktier_app

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Build
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import org.json.JSONObject

class MainActivity : FlutterActivity() {
    private var permissionResult: MethodChannel.Result? = null

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "com.ackwrap.acktier/vpn")
            .setMethodCallHandler(::handleVpn)
    }

    private fun handleVpn(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "disconnect" -> {
                stopService(Intent(this, AckTierVpnService::class.java))
                MobileCore.serviceFailure = null
                result.success(null)
            }
            "status", "join", "importTrust", "forgetTrust", "connect", "rpc" -> {
                MobileCore.worker.execute {
                    try {
                        val context = applicationContext
                        when (call.method) {
                            "status" -> {
                                val status = MobileCore.report(context)
                                runOnUiThread { result.success(status) }
                            }
                            "connect" -> {
                                if (!MobileCore.call(context, "status").optBoolean("ready")) {
                                    throw VpnFailure("vpn_enrollment_required")
                                }
                                runOnUiThread { prepareVpn(result) }
                            }
                            "rpc" -> {
                                val map = call.arguments as? Map<*, *>
                                    ?: throw VpnFailure("vpn_operation_failed", "missing rpc payload")
                                val payload = JSONObject(map)
                                val action = payload.optString("action")
                                if (action.isEmpty()) {
                                    throw VpnFailure("vpn_operation_failed", "missing rpc action")
                                }
                                val reply = MobileCore.requestReply(context, action, payload)
                                reply.optJSONObject("status")?.let { MobileCore.decorateStatus(it) }
                                if (action == "trustedPair" || action == "trustedJoinLocal") {
                                    MobileCore.serviceFailure = null
                                }
                                val encoded = reply.toString()
                                runOnUiThread { result.success(encoded) }
                            }
                            else -> {
                                val arguments = when (call.method) {
                                    "join" -> JSONObject().put("join", JSONObject(call.arguments as Map<*, *>))
                                    "importTrust" -> JSONObject().put("trust", call.arguments as String)
                                    else -> JSONObject()
                                }
                                MobileCore.call(context, call.method, arguments)
                                if (call.method == "join") MobileCore.serviceFailure = null
                                val status = MobileCore.report(context)
                                runOnUiThread { result.success(status) }
                            }
                        }
                    } catch (error: Exception) {
                        runOnUiThread { reportError(result, error) }
                    }
                }
            }
            else -> result.notImplemented()
        }
    }

    @Suppress("DEPRECATION")
    private fun prepareVpn(result: MethodChannel.Result) {
        if (isFinishing || isDestroyed || permissionResult != null) {
            reportError(result, VpnFailure("vpn_enrollment_busy"))
            return
        }
        try {
            val request = VpnService.prepare(this)
            if (request == null) {
                startVpn(result)
            } else {
                permissionResult = result
                startActivityForResult(request, VPN_PERMISSION_REQUEST)
            }
        } catch (error: Exception) {
            permissionResult = null
            reportError(result, error)
        }
    }

    @Deprecated("System VPN permission returns via the activity result.")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != VPN_PERMISSION_REQUEST) return
        val result = permissionResult ?: return
        permissionResult = null
        if (resultCode == Activity.RESULT_OK) startVpn(result)
        else reportError(result, VpnFailure("vpn_permission_denied"))
    }

    private fun startVpn(result: MethodChannel.Result) {
        try {
            MobileCore.starting = true
            MobileCore.serviceFailure = null
            val service = Intent(this, AckTierVpnService::class.java).setAction(AckTierVpnService.CONNECT)
            if (Build.VERSION.SDK_INT >= 26) startForegroundService(service) else startService(service)
            result.success(null)
        } catch (error: Exception) {
            MobileCore.starting = false
            reportError(result, error)
        }
    }

    private fun reportError(result: MethodChannel.Result, error: Exception) {
        result.error((error as? VpnFailure)?.code ?: "vpn_operation_failed", error.message, null)
    }

    private companion object {
        const val VPN_PERMISSION_REQUEST = 41092
    }
}
