package com.ackwrap.acktier_app

import android.content.Context
import org.json.JSONObject
import java.io.File
import java.util.concurrent.Executors

internal class VpnFailure(val code: String, detail: String? = null) : Exception(detail)

internal object MobileCore {
    val worker = Executors.newSingleThreadScheduledExecutor()
    @Volatile var starting = false
    @Volatile var serviceFailure: VpnFailure? = null

    private val library by lazy { System.loadLibrary("acktier_node") }
    private external fun request(message: ByteArray): ByteArray?

    fun requestReply(context: Context, action: String, arguments: JSONObject = JSONObject()): JSONObject {
        val stateDirectory = File(context.noBackupFilesDir, "acktier")
        arguments.put("directory", stateDirectory.absolutePath).put("action", action)
        try {
            library
        } catch (error: LinkageError) {
            throw VpnFailure("vpn_core_unavailable", error.message)
        }
        val raw = request(arguments.toString().toByteArray(Charsets.UTF_8))
            ?: throw VpnFailure("invalid_response")
        val reply = JSONObject(raw.toString(Charsets.UTF_8))
        val code = reply.optString("code")
        if (code.isNotEmpty()) throw VpnFailure(code, reply.optString("detail"))
        return reply
    }

    fun call(context: Context, action: String, arguments: JSONObject = JSONObject()): JSONObject =
        requestReply(context, action, arguments).getJSONObject("status")

    fun decorateStatus(status: JSONObject): JSONObject {
        status.put("starting", starting)
        val failure = serviceFailure
        if (failure != null) {
            status.put("errorCode", failure.code).putOpt("errorDetail", failure.message)
        }
        return status
    }

    fun report(context: Context): String = decorateStatus(call(context, "status")).toString()
}
