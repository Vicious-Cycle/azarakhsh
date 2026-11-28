package com.example.core.ai

/** Quick-action menu of the Lona chat. Every sendText is a command LonaAiEngine.handleCommand understands. */
object LonaMenu {
    sealed interface Item
    data class Action(val icon: String, val label: String, val sendText: String) : Item
    data class Toggle(val icon: String, val label: String, val onText: String, val offText: String) : Item
    data class Tab(val title: String, val items: List<Item>)

    val tabs: List<Tab> = listOf(
        Tab(
            "اتصال",
            listOf(
                Action("⚡", "وصل شو", "وصل شو"),
                Action("⏹", "قطع کن", "قطع کن"),
                Action("🔁", "دوباره وصل کن", "دوباره وصل کن"),
                Action("➡️", "روش بعدی", "روش بعدی")
            )
        ),
        Tab(
            "شبکه",
            listOf(
                Action("📊", "وضعیت", "وضعیت"),
                Action("🔍", "اسکن IP تمیز", "اسکن IP تمیز")
            )
        ),
        Tab(
            "ابزار",
            listOf(
                Action("📄", "ارسال لاگ", "لاگ رو بفرست")
            )
        )
    )
}
