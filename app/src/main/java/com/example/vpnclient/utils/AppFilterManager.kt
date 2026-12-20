package com.example.vpnclient.utils

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager

object AppFilterManager {
    private const val PREF_NAME = "ngozar_per_app_prefs"
    private const val KEY_PACKAGES = "selected_packages"
    private const val KEY_MODE_INCLUDE = "mode_include"

    /** Known Iranian banking, payment, domestic transport, shopping, telecom & messenger package patterns. */
    private val IRAN_APP_EXACT_OR_PREFIX = listOf(
        // Banking & Payment
        "com.sibche.aspardproject.app", // AsanPardakht (AP)
        "com.asanpardakht",
        "com.farakav",
        "com.baman",
        "com.tosan",
        "com.behpardakht",
        "com.sadad",
        "com.bmi",
        "com.isc",
        "com.bpm",
        "com.tejaratbank",
        "com.bankmelli",
        "com.bankmellat",
        "com.saderat",
        "com.bsi.",
        "com.samanpr",
        "com.sb24",
        "com.bpi.",
        "com.pasargad",
        "com.wepod",
        "com.blubank",
        "ir.blubank",
        "com.refah",
        "com.sepah",
        "com.bki.",
        "com.keshavarzi",
        "com.ayandeh",
        "com.parsian",
        "com.pec.",
        "com.shahr",
        "com.resalat",
        "com.qmb.",
        "com.mehriran",
        "com.enbank",
        "com.karafarin",
        "com.sinabank",
        "com.postbank",
        "com.tourismbank",
        "com.gardeshgari",
        "com.daybank",
        "com.sarmayeh",
        "com.izbank",
        "com.top.",
        "ir.top.",
        "com.pna.",
        "com.fanap",
        "com.pod.",
        "com.sekeh",
        "com.724",
        "ir.sep.",
        "ir.shaparak",
        "ir.divar",
        "ir.digikala",
        "com.digikala",
        "cab.snapp",
        "com.zoodfood",
        "ir.tapsi",
        "taxi.tap30",
        "ir.torob",
        "ir.sheypoor",
        "ir.alibaba",
        "ir.mrbilit",
        "ir.balad",
        "org.rajman.neshan",
        "ir.neshan",
        "ir.rubika",
        "app.rbmain",
        "ir.eitaa",
        "ir.nasim", // Bale
        "ir.bale",
        "mobi.mmdt.ott", // Soroush
        "ir.medu.shad",
        "com.gapafzar",
        "net.igap",
        "com.mtnirancell",
        "com.mci.my",
        "ir.mci.",
        "ir.rightel",
        "ir.shatel",
        "com.aparat",
        "com.filimo",
        "com.namava",
        "com.farsitel.bazaar",
        "ir.mservices.market", // Myket
        "ir.telewebion",
        "com.varzesh3"
    )

    private val IRAN_KEYWORD_HINTS = listOf(
        "mellat", "melli", "saderat", "tejarat", "pasargad", "keshavarzi", "sepah",
        "refah", "ayandeh", "parsian", "blubank", "wepod", "shaparak", "asanpardakht",
        "snapp", "tapsi", "digikala", "divar", "torob", "rubika", "eitaa", "balad",
        "neshan", "irancell", "cafebazaar", "myket", "aparat", "filimo", "namava"
    )

    fun isModeInclude(context: Context): Boolean {
        val prefs = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        return prefs.getBoolean(KEY_MODE_INCLUDE, false)
    }

    fun setModeInclude(context: Context, isInclude: Boolean) {
        val prefs = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        prefs.edit().putBoolean(KEY_MODE_INCLUDE, isInclude).apply()
    }

    fun getSelectedPackages(context: Context): Set<String> {
        val prefs = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        return prefs.getStringSet(KEY_PACKAGES, null)?.toSet() ?: emptySet()
    }

    fun saveSelectedPackages(context: Context, packages: Set<String>) {
        val prefs = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        prefs.edit().putStringSet(KEY_PACKAGES, HashSet(packages)).apply()
    }

    /**
     * Scans installed non-system apps and detects Iranian banking, payment, shopping,
     * transport, telecom & domestic apps for 1-tap Smart Iran App Bypass.
     */
    fun detectInstalledIranBankingAndDomesticApps(context: Context): Set<String> {
        val pm = context.packageManager
        val installed = try {
            pm.getInstalledApplications(PackageManager.GET_META_DATA)
        } catch (_: Throwable) {
            emptyList()
        }
        val matched = linkedSetOf<String>()
        for (app in installed) {
            if ((app.flags and ApplicationInfo.FLAG_SYSTEM) != 0) continue
            val pkg = app.packageName ?: continue
            if (pkg == context.packageName) continue
            val low = pkg.lowercase()
            val isMatch = low.startsWith("ir.") ||
                IRAN_APP_EXACT_OR_PREFIX.any { low == it || low.startsWith(it) } ||
                IRAN_KEYWORD_HINTS.any { low.contains(it) }
            if (isMatch) matched.add(pkg)
        }
        return matched
    }
}
