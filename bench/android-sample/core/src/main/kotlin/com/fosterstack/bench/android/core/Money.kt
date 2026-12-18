package com.fosterstack.bench.android.core

data class Money(val cents: Long, val currency: String) {
    operator fun plus(other: Money): Money {
        require(currency == other.currency) { "currency mismatch: $currency and ${other.currency}" }
        return Money(cents + other.cents, currency)
    }

    override fun toString(): String = "%d.%02d %s".format(cents / 100, cents % 100, currency)
}
