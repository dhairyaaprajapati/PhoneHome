package io.github.dhairyaaprajapati.phonehome

import android.app.Application

class PhoneHomeApp : Application() {
    override fun onCreate() {
        super.onCreate()
        Notifications.createChannels(this)
        // Make sure protection is running whenever the app process starts (e.g. after an update).
        GuardService.start(this)
    }
}
