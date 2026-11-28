package com.bugtracex.app.util

import android.app.Activity
import android.app.AlertDialog
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.Settings
import android.widget.Toast
import androidx.activity.result.ActivityResultLauncher
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat

object PermissionManager {

    private const val STORAGE_REQUEST_CODE = 1001
    private const val MANAGE_REQUEST_CODE = 1002

    // ===== CHECK IF STORAGE PERMISSIONS ARE GRANTED =====
    fun hasStoragePermission(context: Context): Boolean {
        return when {
            // Android 11+ (API 30+): Need MANAGE_EXTERNAL_STORAGE
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.R -> {
                Environment.isExternalStorageManager()
            }
            // Android 6-10 (API 23-29): Need READ_EXTERNAL_STORAGE
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.M -> {
                ContextCompat.checkSelfPermission(
                    context,
                    android.Manifest.permission.READ_EXTERNAL_STORAGE
                ) == PackageManager.PERMISSION_GRANTED
            }
            // Android 5 and below: No runtime permissions needed
            else -> true
        }
    }

    // ===== REQUEST STORAGE PERMISSION =====
    fun requestStoragePermission(
        activity: Activity,
        onGranted: (() -> Unit)? = null,
        onDenied: (() -> Unit)? = null
    ) {
        when {
            // Android 11+ (API 30+): MANAGE_EXTERNAL_STORAGE
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.R -> {
                if (Environment.isExternalStorageManager()) {
                    onGranted?.invoke()
                } else {
                    showManageStorageDialog(activity, onGranted, onDenied)
                }
            }
            // Android 6-10 (API 23-29): Runtime permissions
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.M -> {
                val perms = mutableListOf<String>()
                perms.add(android.Manifest.permission.READ_EXTERNAL_STORAGE)
                if (Build.VERSION.SDK_INT <= Build.VERSION_CODES.P) {
                    perms.add(android.Manifest.permission.WRITE_EXTERNAL_STORAGE)
                }

                val missing = perms.filter {
                    ContextCompat.checkSelfPermission(activity, it) != PackageManager.PERMISSION_GRANTED
                }

                if (missing.isEmpty()) {
                    onGranted?.invoke()
                } else {
                    ActivityCompat.requestPermissions(
                        activity,
                        missing.toTypedArray(),
                        STORAGE_REQUEST_CODE
                    )
                }
            }
            else -> onGranted?.invoke()
        }
    }

    // ===== SHOW DIALOG FOR MANAGE EXTERNAL STORAGE (API 30+) =====
    private fun showManageStorageDialog(
        activity: Activity,
        onGranted: (() -> Unit)?,
        onDenied: (() -> Unit)?
    ) {
        AlertDialog.Builder(activity)
            .setTitle("Storage Permission Required")
            .setMessage(
                "BugTraceX needs access to all files so it can read .txt files from " +
                "the Download/BugTraceX folder and save scan results.\n\n" +
                "Please toggle ON \"Allow access to manage all files\"."
            )
            .setPositiveButton("Grant Permission") { _, _ ->
                try {
                    val intent = Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION).apply {
                        data = Uri.parse("package:${activity.packageName}")
                    }
                    activity.startActivity(intent)
                } catch (e: Exception) {
                    // Fallback to general manage storage settings
                    try {
                        val intent = Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION)
                        activity.startActivity(intent)
                    } catch (e2: Exception) {
                        Toast.makeText(activity, "Please grant All Files Access from Settings", Toast.LENGTH_LONG).show()
                    }
                }
            }
            .setNegativeButton("Cancel") { _, _ ->
                onDenied?.invoke()
            }
            .setCancelable(false)
            .show()
    }

    // ===== SHOW DENIED DIALOG WITH SETTINGS BUTTON =====
    fun showDeniedDialog(activity: Activity, message: String? = null) {
        AlertDialog.Builder(activity)
            .setTitle("Storage Permission Required")
            .setMessage(
                message ?: "BugTraceX needs storage access to read .txt files from " +
                    "Download/BugTraceX folder and save scan results."
            )
            .setPositiveButton("Grant Permission") { _, _ ->
                requestStoragePermission(activity)
            }
            .setNegativeButton("Open Settings") { _, _ ->
                try {
                    val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                        data = Uri.parse("package:${activity.packageName}")
                    }
                    activity.startActivity(intent)
                } catch (e: Exception) {
                    Toast.makeText(activity, "Enable Storage permission from App Settings", Toast.LENGTH_LONG).show()
                }
            }
            .setCancelable(false)
            .show()
    }

    // ===== HANDLE PERMISSION REQUEST RESULT =====
    fun handlePermissionResult(
        activity: Activity,
        requestCode: Int,
        grantResults: IntArray,
        onGranted: (() -> Unit)? = null,
        onDenied: (() -> Unit)? = null
    ): Boolean {
        return when (requestCode) {
            STORAGE_REQUEST_CODE -> {
                if (grantResults.isNotEmpty() && grantResults.all { it == PackageManager.PERMISSION_GRANTED }) {
                    // For API 30+, also check MANAGE_EXTERNAL_STORAGE
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                        if (Environment.isExternalStorageManager()) {
                            onGranted?.invoke()
                            true
                        } else {
                            showManageStorageDialog(activity, onGranted, onDenied)
                            true
                        }
                    } else {
                        onGranted?.invoke()
                        true
                    }
                } else {
                    showDeniedDialog(activity)
                    onDenied?.invoke()
                    true
                }
            }
            else -> false
        }
    }
}


