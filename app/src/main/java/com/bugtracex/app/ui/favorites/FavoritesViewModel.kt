package com.bugtracex.app.ui.favorites

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.bugtracex.app.App
import com.bugtracex.app.data.entity.ScanResultEntity
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

class FavoritesViewModel(app: Application) : AndroidViewModel(app) {

    private val dao = (app as App).database.scanResultDao()

    /** null = abhi load ho raha hai. Room Flow re-emit karta hai, to un-favorite karte hi row hat jaati hai. */
    val favorites: StateFlow<List<ScanResultEntity>?> =
        dao.getFavorites().stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), null)

    fun toggleFavorite(result: ScanResultEntity) {
        viewModelScope.launch { dao.setFavorite(result.id, !result.isFavorite) }
    }
}
