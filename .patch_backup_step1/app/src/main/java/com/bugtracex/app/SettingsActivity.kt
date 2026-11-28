package com.bugtracex.app

import android.content.Intent
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.os.Bundle
import android.view.Gravity
import android.view.View
import android.view.Window
import androidx.appcompat.app.AppCompatActivity
import com.bugtracex.app.databinding.ActivitySettingsBinding
import com.bugtracex.app.databinding.DialogAboutBinding
import com.bugtracex.app.databinding.DialogThemePickerBinding
import com.bugtracex.app.util.ThemeManager

class SettingsActivity : AppCompatActivity() {

    private lateinit var binding: ActivitySettingsBinding

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivitySettingsBinding.inflate(layoutInflater)
        setContentView(binding.root)

        binding.btnBack.setOnClickListener { finish() }
        binding.btnBack_language.setOnClickListener { startActivity(android.content.Intent(this, LanguageSettingsActivity::class.java)) }

        updateThemeValueLabel()

        binding.cardTheme.setOnClickListener {
            showThemePickerDialog()
        }

        binding.cardScanHistory.setOnClickListener {
            startActivity(Intent(this, HistoryActivity::class.java))
        }

        binding.cardAppLogger.setOnClickListener {
            startActivity(Intent(this, ErrorLogsActivity::class.java))
        }

        binding.cardAbout.setOnClickListener {
            showAboutDialog()
        }
    }

    private fun updateThemeValueLabel() {
        val mode = ThemeManager.getSavedMode(this)
        binding.txtThemeValue.text = ThemeManager.getDisplayName(mode)
    }

    private fun showThemePickerDialog() {
        val currentMode = ThemeManager.getSavedMode(this)

        val dialog = android.app.Dialog(this)
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE)
        val dBinding = DialogThemePickerBinding.inflate(layoutInflater)
        dialog.setContentView(dBinding.root)
        dialog.window?.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
        dialog.window?.setGravity(Gravity.BOTTOM)
        dialog.window?.setLayout(
            android.view.ViewGroup.LayoutParams.MATCH_PARENT,
            android.view.ViewGroup.LayoutParams.WRAP_CONTENT
        )

        fun renderSelection(mode: String) {
            dBinding.optLight.isSelected  = mode == ThemeManager.MODE_LIGHT
            dBinding.optDark.isSelected   = mode == ThemeManager.MODE_DARK
            dBinding.optSystem.isSelected = mode == ThemeManager.MODE_SYSTEM

            dBinding.checkLight.visibility  = if (mode == ThemeManager.MODE_LIGHT)  View.VISIBLE else View.GONE
            dBinding.checkDark.visibility   = if (mode == ThemeManager.MODE_DARK)   View.VISIBLE else View.GONE
            dBinding.checkSystem.visibility = if (mode == ThemeManager.MODE_SYSTEM) View.VISIBLE else View.GONE
        }

        fun choose(mode: String) {
            ThemeManager.setMode(this, mode)
            dialog.dismiss()
            // Restart the whole task so every activity still on the back stack
            // (MainActivity, HostScannerActivity, etc.) is recreated with the
            // new theme too — recreate() alone only affected SettingsActivity.
            val intent = Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK
            }
            startActivity(intent)
        }

        renderSelection(currentMode)

        dBinding.optLight.setOnClickListener  { choose(ThemeManager.MODE_LIGHT) }
        dBinding.optDark.setOnClickListener   { choose(ThemeManager.MODE_DARK) }
        dBinding.optSystem.setOnClickListener { choose(ThemeManager.MODE_SYSTEM) }
        dBinding.btnCancel.setOnClickListener { dialog.dismiss() }

        dialog.show()
    }

    private fun showAboutDialog() {
        val dialog = android.app.Dialog(this)
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE)
        val dBinding = DialogAboutBinding.inflate(layoutInflater)
        dialog.setContentView(dBinding.root)
        dialog.window?.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
        dialog.window?.setGravity(Gravity.BOTTOM)
        dialog.window?.setLayout(
            android.view.ViewGroup.LayoutParams.MATCH_PARENT,
            android.view.ViewGroup.LayoutParams.WRAP_CONTENT
        )

        dBinding.txtDialogVersion.text = "Version 1.0.0"
        dBinding.btnAboutOk.setOnClickListener { dialog.dismiss() }

        dialog.show()
    }
}
