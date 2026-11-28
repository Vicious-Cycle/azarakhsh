package com.example.core.logging

import android.content.Context
import android.content.Intent
import androidx.core.content.FileProvider
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Writes the diagnostic log to a real .txt file and opens the system share sheet with that file attached. */
object LogFileShare {
    fun writeLogFile(context: Context, entries: List<TunnelLogEntry> = TunnelLogger.snapshot()): File {
        val dir = File(context.cacheDir, "shared_logs").apply { mkdirs() }
        dir.listFiles()?.sortedByDescending { it.lastModified() }?.drop(3)?.forEach { runCatching { it.delete() } }
        val stamp = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date())
        val f = File(dir, "azarakhsh-log-$stamp.txt")
        f.writeText(TunnelLogger.exportAsText(entries), Charsets.UTF_8)
        return f
    }

    /** Returns true when the share sheet was opened. */
    fun share(context: Context, entries: List<TunnelLogEntry> = TunnelLogger.snapshot()): Boolean = runCatching {
        val file = writeLogFile(context, entries)
        val uri = FileProvider.getUriForFile(context, context.packageName + ".logfileprovider", file)
        val send = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_SUBJECT, "Azarakhsh Logs")
            putExtra(Intent.EXTRA_STREAM, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        val chooser = Intent.createChooser(send, "ارسال فایل لاگ").apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        context.startActivity(chooser)
        true
    }.getOrDefault(false)
}
