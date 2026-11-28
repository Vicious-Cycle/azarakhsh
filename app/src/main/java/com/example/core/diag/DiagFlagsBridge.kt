package com.example.core.diag

import com.example.core.logging.DiagFlag
import com.example.core.logging.DiagFlags

/** Tiny helper so network code reads the switches without importing the logging package everywhere. */
object DiagFlagsBridge {
    fun warmPoolOn(): Boolean = DiagFlags.on(DiagFlag.WARM_POOL)
}
