package com.dotproxy.app.service

import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import androidx.annotation.RequiresApi
import com.dotproxy.app.data.ConnectionState
import com.dotproxy.app.data.SettingsRepository

@RequiresApi(Build.VERSION_CODES.N)
class DotProxyTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        refreshTile()
    }

    override fun onClick() {
        super.onClick()
        val state = SettingsRepository.runtime.value.state
        if (state == ConnectionState.CONNECTED || state == ConnectionState.CONNECTING || state == ConnectionState.PROBING) {
            DotProxyVpnService.stop(this)
        } else if (VpnService.prepare(this) == null) {
            DotProxyVpnService.start(this)
        }
        refreshTile()
    }

    private fun refreshTile() {
        val tile = qsTile ?: return
        val runtime = SettingsRepository.runtime.value
        tile.state = when (runtime.state) {
            ConnectionState.CONNECTED, ConnectionState.CONNECTING, ConnectionState.PROBING -> Tile.STATE_ACTIVE
            else -> Tile.STATE_INACTIVE
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = runtime.statusText
        }
        tile.updateTile()
    }
}
