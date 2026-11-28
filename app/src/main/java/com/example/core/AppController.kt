package com.example.core

/**
 * Bridge between Lona (chat) and the real UI. MainActivity registers the handlers while it is alive;
 * Lona calls them. A handler that is null means the app screen is not open, and Lona says so honestly.
 */
object AppController {
    @Volatile var connectHandler: (() -> Unit)? = null
    @Volatile var disconnectHandler: (() -> Unit)? = null
    /** tab id: connect | servers | reports | guide. Returns true if the tab exists. */
    @Volatile var navigateHandler: ((String) -> Boolean)? = null
    @Volatile var shareLogsHandler: (() -> Boolean)? = null
    @Volatile var themeToggleHandler: (() -> Unit)? = null
    @Volatile var logsPauseHandler: (() -> Unit)? = null
    @Volatile var logsClearHandler: (() -> Unit)? = null
}
