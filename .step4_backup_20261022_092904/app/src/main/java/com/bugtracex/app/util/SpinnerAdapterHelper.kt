package com.bugtracex.app.util

import android.content.res.Configuration
import android.content.Context
import android.graphics.Color
import android.view.View
import android.view.ViewGroup
import android.widget.ArrayAdapter
import android.widget.TextView

/**
 * Premium fix: shared helper that builds a theme-aware ArrayAdapter for
 * every spinner in the app (Host Scanner, CIDR Scanner, Host Checker,
 * Subfinder). Ensures spinner text is always readable:
 *  - Dark mode / dark system mode  -> white text
 *  - Light mode / light system mode -> black text
 *
 * Works correctly with "System Default" theme mode too, because
 * ThemeManager applies AppCompatDelegate.setDefaultNightMode(...) which
 * updates getResources().getConfiguration().uiMode at runtime — so this
 * check always reflects the mode actually being displayed, not just the
 * raw OS setting.
 */
object SpinnerAdapterHelper {

    fun isNightMode(context: Context): Boolean {
        val uiMode = context.resources.configuration.uiMode
        return (uiMode and Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES
    }

    fun <T> build(context: Context, items: List<T>): ArrayAdapter<T> {
        val night = isNightMode(context)
        val closedTextColor = if (night) Color.WHITE else Color.BLACK
        val dropdownTextColor = if (night) Color.WHITE else Color.BLACK
        val dropdownBgColor = if (night) Color.parseColor("#1E1B24") else Color.WHITE

        val adapter = object : ArrayAdapter<T>(context, android.R.layout.simple_spinner_item, items) {
            override fun getView(position: Int, convertView: View?, parent: ViewGroup): View {
                val v = super.getView(position, convertView, parent)
                (v as? TextView)?.apply {
                    setTextColor(closedTextColor)
                    textSize = 14f
                    setPadding(24, paddingTop, 12, paddingBottom)
                }
                return v
            }

            override fun getDropDownView(position: Int, convertView: View?, parent: ViewGroup): View {
                val v = super.getDropDownView(position, convertView, parent)
                (v as? TextView)?.apply {
                    setTextColor(dropdownTextColor)
                    setBackgroundColor(dropdownBgColor)
                    textSize = 14f
                    setPadding(24, 20, 24, 20)
                }
                return v
            }
        }
        adapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item)
        return adapter
    }
}
