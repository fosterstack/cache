package com.fosterstack.bench.android.feature

import com.fosterstack.bench.android.core.Money

class Cart(private val currency: String) {
    private val items = mutableListOf<Pair<String, Money>>()

    fun add(name: String, price: Money) {
        items += name to price
    }

    fun total(): Money = items.fold(Money(0, currency)) { sum, item -> sum + item.second }
}
