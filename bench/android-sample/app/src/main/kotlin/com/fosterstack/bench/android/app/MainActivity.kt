package com.fosterstack.bench.android.app

import android.app.Activity
import android.os.Bundle
import android.widget.TextView
import com.fosterstack.bench.android.core.Money
import com.fosterstack.bench.android.feature.Cart

class MainActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val cart = Cart("EUR")
        cart.add("coffee", Money(350, "EUR"))
        setContentView(TextView(this).apply { text = getString(R.string.total, cart.total().toString()) })
    }
}
