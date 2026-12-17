package com.dotproxy.app

import android.app.Application
import com.dotproxy.app.data.SettingsRepository

class DotProxyApp : Application() {
    lateinit var repository: SettingsRepository
        private set

    override fun onCreate() {
        super.onCreate()
        repository = SettingsRepository(this)
    }
}
