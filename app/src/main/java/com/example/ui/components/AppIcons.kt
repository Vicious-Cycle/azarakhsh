package com.example.ui.components

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathFillType
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.PathBuilder
import androidx.compose.ui.graphics.vector.path
import androidx.compose.ui.unit.dp

/**
 * 100% Custom bespoke line-stroke icon pack for Azarakhsh (1.8f uniform rounded stroke).
 * Zero dependency on Material filled icons.
 */
object AppIcons {

    private fun vec(name: String, block: ImageVector.Builder.() -> Unit): ImageVector =
        ImageVector.Builder(
            name = name,
            defaultWidth = 24.dp,
            defaultHeight = 24.dp,
            viewportWidth = 24f,
            viewportHeight = 24f
        ).apply(block).build()

    private fun ImageVector.Builder.strokePath(
        strokeWidth: Float = 1.85f,
        block: PathBuilder.() -> Unit
    ) {
        path(
            fill = null,
            stroke = SolidColor(Color.Black),
            strokeLineWidth = strokeWidth,
            strokeLineCap = StrokeCap.Round,
            strokeLineJoin = StrokeJoin.Round,
            pathFillType = PathFillType.NonZero,
            pathBuilder = block
        )
    }

    val Add: ImageVector by lazy {
        vec("Add") {
            strokePath {
                moveTo(12f, 5f); verticalLineTo(19f)
                moveTo(5f, 12f); horizontalLineTo(19f)
            }
        }
    }

    val Close: ImageVector by lazy {
        vec("Close") {
            strokePath {
                moveTo(18f, 6f); lineTo(6f, 18f)
                moveTo(6f, 6f); lineTo(18f, 18f)
            }
        }
    }

    val CheckCircle: ImageVector by lazy {
        vec("CheckCircle") {
            strokePath {
                moveTo(21f, 12f)
                arcToRelative(9f, 9f, 0f, true, true, -18f, 0f)
                arcToRelative(9f, 9f, 0f, true, true, 18f, 0f)
                moveTo(8.5f, 12.5f); lineTo(11f, 15f); lineTo(15.5f, 9.5f)
            }
        }
    }

    val Delete: ImageVector by lazy {
        vec("Delete") {
            strokePath {
                moveTo(4f, 7f); horizontalLineTo(20f)
                moveTo(10f, 11f); verticalLineTo(17f)
                moveTo(14f, 11f); verticalLineTo(17f)
                moveTo(6f, 7f); lineTo(7f, 19f)
                curveTo(7.1f, 20.1f, 8f, 21f, 9f, 21f)
                horizontalLineTo(15f)
                curveTo(16f, 21f, 16.9f, 20.1f, 17f, 19f)
                lineTo(18f, 7f)
                moveTo(9f, 7f); verticalLineTo(4.5f)
                curveTo(9f, 3.9f, 9.5f, 3.5f, 10f, 3.5f)
                horizontalLineTo(14f)
                curveTo(14.5f, 3.5f, 15f, 3.9f, 15f, 4.5f)
                verticalLineTo(7f)
            }
        }
    }

    val Edit: ImageVector by lazy {
        vec("Edit") {
            strokePath {
                moveTo(12f, 20f); horizontalLineTo(20f)
                moveTo(16.5f, 3.5f)
                curveTo(17.3f, 2.7f, 18.7f, 2.7f, 19.5f, 3.5f)
                curveTo(20.3f, 4.3f, 20.3f, 5.7f, 19.5f, 6.5f)
                lineTo(8f, 18f)
                lineTo(4f, 19f)
                lineTo(5f, 15f)
                close()
            }
        }
    }

    val ExpandMore: ImageVector by lazy {
        vec("ExpandMore") {
            strokePath {
                moveTo(6f, 9f); lineTo(12f, 15f); lineTo(18f, 9f)
            }
        }
    }

    val ExpandLess: ImageVector by lazy {
        vec("ExpandLess") {
            strokePath {
                moveTo(6f, 15f); lineTo(12f, 9f); lineTo(18f, 15f)
            }
        }
    }

    val Lock: ImageVector by lazy {
        vec("Lock") {
            strokePath {
                moveTo(5f, 11f)
                horizontalLineTo(19f)
                curveTo(19.6f, 11f, 20f, 11.4f, 20f, 12f)
                verticalLineTo(19f)
                curveTo(20f, 20.1f, 19.1f, 21f, 18f, 21f)
                horizontalLineTo(6f)
                curveTo(4.9f, 21f, 4f, 20.1f, 4f, 19f)
                verticalLineTo(12f)
                curveTo(4f, 11.4f, 4.4f, 11f, 5f, 11f)
                close()
                moveTo(8f, 11f); verticalLineTo(7f)
                curveTo(8f, 4.8f, 9.8f, 3f, 12f, 3f)
                curveTo(14.2f, 3f, 16f, 4.8f, 16f, 7f)
                verticalLineTo(11f)
            }
        }
    }

    val Share: ImageVector by lazy {
        vec("Share") {
            strokePath {
                moveTo(18f, 5f); arcToRelative(2.5f, 2.5f, 0f, true, false, 0.01f, 0f)
                moveTo(6f, 12f); arcToRelative(2.5f, 2.5f, 0f, true, false, 0.01f, 0f)
                moveTo(18f, 19f); arcToRelative(2.5f, 2.5f, 0f, true, false, 0.01f, 0f)
                moveTo(8.2f, 10.8f); lineTo(15.8f, 6.2f)
                moveTo(8.2f, 13.2f); lineTo(15.8f, 17.8f)
            }
        }
    }

    val Sync: ImageVector by lazy {
        vec("Sync") {
            strokePath {
                moveTo(20f, 11f)
                curveTo(19.5f, 6.8f, 16.1f, 3.5f, 12f, 3.5f)
                curveTo(8.6f, 3.5f, 5.7f, 5.6f, 4.4f, 8.6f)
                moveTo(4f, 4.5f); verticalLineTo(8.8f); horizontalLineTo(8.3f)
                moveTo(4f, 13f)
                curveTo(4.5f, 17.2f, 7.9f, 20.5f, 12f, 20.5f)
                curveTo(15.4f, 20.5f, 18.3f, 18.4f, 19.6f, 15.4f)
                moveTo(20f, 19.5f); verticalLineTo(15.2f); horizontalLineTo(15.7f)
            }
        }
    }

    val Power: ImageVector by lazy {
        vec("Power") {
            strokePath(strokeWidth = 2.0f) {
                moveTo(12f, 3f); verticalLineTo(11f)
                moveTo(17.6f, 6.6f)
                curveTo(19.1f, 8f, 20f, 9.9f, 20f, 12f)
                curveTo(20f, 16.4f, 16.4f, 20f, 12f, 20f)
                curveTo(7.6f, 20f, 4f, 16.4f, 4f, 12f)
                curveTo(4f, 9.9f, 4.9f, 8f, 6.4f, 6.6f)
            }
        }
    }

    val ShieldFilled: ImageVector by lazy {
        vec("ShieldFilled") {
            path(fill = SolidColor(Color.Black)) {
                moveTo(12f, 2.5f)
                lineTo(4.5f, 5.5f)
                verticalLineTo(11.2f)
                curveTo(4.5f, 16.1f, 7.7f, 20.5f, 12f, 21.8f)
                curveTo(16.3f, 20.5f, 19.5f, 16.1f, 19.5f, 11.2f)
                verticalLineTo(5.5f)
                close()
            }
        }
    }

    val ShieldOutlined: ImageVector by lazy {
        vec("ShieldOutlined") {
            strokePath {
                moveTo(12f, 2.8f)
                lineTo(4.5f, 5.8f)
                verticalLineTo(11.3f)
                curveTo(4.5f, 16f, 7.6f, 20.2f, 12f, 21.5f)
                curveTo(16.4f, 20.2f, 19.5f, 16f, 19.5f, 11.3f)
                verticalLineTo(5.8f)
                close()
            }
        }
    }

    val Hub: ImageVector by lazy {
        vec("Hub") {
            strokePath {
                moveTo(12f, 9.5f); arcToRelative(2.5f, 2.5f, 0f, true, false, 0.01f, 0f)
                moveTo(5.5f, 5.5f); arcToRelative(1.8f, 1.8f, 0f, true, false, 0.01f, 0f)
                moveTo(18.5f, 5.5f); arcToRelative(1.8f, 1.8f, 0f, true, false, 0.01f, 0f)
                moveTo(5.5f, 18.5f); arcToRelative(1.8f, 1.8f, 0f, true, false, 0.01f, 0f)
                moveTo(18.5f, 18.5f); arcToRelative(1.8f, 1.8f, 0f, true, false, 0.01f, 0f)
                moveTo(7f, 7f); lineTo(10.2f, 10.2f)
                moveTo(17f, 7f); lineTo(13.8f, 10.2f)
                moveTo(7f, 17f); lineTo(10.2f, 13.8f)
                moveTo(17f, 17f); lineTo(13.8f, 13.8f)
            }
        }
    }

    val Assessment: ImageVector by lazy {
        vec("Assessment") {
            strokePath {
                moveTo(4f, 4f); horizontalLineTo(20f); verticalLineTo(20f); horizontalLineTo(4f); close()
                moveTo(8f, 16f); verticalLineTo(12f)
                moveTo(12f, 16f); verticalLineTo(8f)
                moveTo(16f, 16f); verticalLineTo(10f)
            }
        }
    }

    val Code: ImageVector by lazy {
        vec("Code") {
            strokePath {
                moveTo(8f, 8f); lineTo(3.5f, 12f); lineTo(8f, 16f)
                moveTo(16f, 8f); lineTo(20.5f, 12f); lineTo(16f, 16f)
                moveTo(13.5f, 6f); lineTo(10.5f, 18f)
            }
        }
    }

    val CloudDone: ImageVector by lazy {
        vec("CloudDone") {
            strokePath {
                moveTo(6.5f, 18f)
                horizontalLineTo(17.5f)
                curveTo(19.7f, 18f, 21.5f, 16.2f, 21.5f, 14f)
                curveTo(21.5f, 11.9f, 19.9f, 10.2f, 17.8f, 10f)
                curveTo(17.1f, 6.9f, 14.3f, 4.8f, 11.2f, 5.2f)
                curveTo(8.6f, 5.5f, 6.6f, 7.5f, 6.2f, 10.1f)
                curveTo(4.1f, 10.5f, 2.5f, 12.3f, 2.5f, 14.5f)
                curveTo(2.5f, 16.4f, 4.3f, 18f, 6.5f, 18f)
                close()
                moveTo(9.5f, 13.5f); lineTo(11.3f, 15.3f); lineTo(15f, 11.5f)
            }
        }
    }

    val CloudOff: ImageVector by lazy {
        vec("CloudOff") {
            strokePath {
                moveTo(4f, 4f); lineTo(20f, 20f)
                moveTo(7f, 18f); horizontalLineTo(16.5f)
                moveTo(19.5f, 16.5f)
                curveTo(20.7f, 15.8f, 21.5f, 14.5f, 21.5f, 13f)
                curveTo(21.5f, 11f, 19.9f, 9.3f, 17.8f, 9.1f)
                curveTo(17.2f, 6.3f, 14.7f, 4.5f, 11.8f, 4.8f)
                moveTo(6.2f, 10.2f)
                curveTo(4.1f, 10.6f, 2.5f, 12.4f, 2.5f, 14.5f)
                curveTo(2.5f, 16.4f, 4.3f, 18f, 6.5f, 18f)
            }
        }
    }

    val ContentCopy: ImageVector by lazy {
        vec("ContentCopy") {
            strokePath {
                moveTo(9f, 9f); horizontalLineTo(19f); verticalLineTo(20f); horizontalLineTo(9f); close()
                moveTo(15f, 9f); verticalLineTo(5f); horizontalLineTo(5f); verticalLineTo(16f); horizontalLineTo(9f)
            }
        }
    }

    val Speed: ImageVector by lazy {
        vec("Speed") {
            strokePath {
                moveTo(4.5f, 17f)
                curveTo(3.5f, 15.5f, 3f, 13.8f, 3f, 12f)
                curveTo(3f, 7f, 7f, 3f, 12f, 3f)
                curveTo(17f, 3f, 21f, 7f, 21f, 12f)
                curveTo(21f, 13.8f, 20.5f, 15.5f, 19.5f, 17f)
                moveTo(12f, 14f); lineTo(16.5f, 9.5f)
                moveTo(12f, 14f); arcToRelative(1.2f, 1.2f, 0f, true, false, 0.01f, 0f)
            }
        }
    }

    val Globe: ImageVector by lazy {
        vec("Globe") {
            strokePath {
                moveTo(21f, 12f)
                arcToRelative(9f, 9f, 0f, true, true, -18f, 0f)
                arcToRelative(9f, 9f, 0f, true, true, 18f, 0f)
                moveTo(3.6f, 9f); horizontalLineTo(20.4f)
                moveTo(3.6f, 15f); horizontalLineTo(20.4f)
                moveTo(12f, 3f)
                curveTo(14.5f, 5.8f, 15.5f, 8.8f, 15.5f, 12f)
                curveTo(15.5f, 15.2f, 14.5f, 18.2f, 12f, 21f)
                moveTo(12f, 3f)
                curveTo(9.5f, 5.8f, 8.5f, 8.8f, 8.5f, 12f)
                curveTo(8.5f, 15.2f, 9.5f, 18.2f, 12f, 21f)
            }
        }
    }

    val Radar: ImageVector by lazy {
        vec("Radar") {
            strokePath {
                moveTo(12f, 12f); arcToRelative(9f, 9f, 0f, true, false, 0.01f, 0f)
                moveTo(12f, 12f); arcToRelative(5f, 5f, 0f, true, false, 0.01f, 0f)
                moveTo(12f, 12f); lineTo(18.3f, 5.7f)
            }
        }
    }

    val Dns: ImageVector by lazy {
        vec("Dns") {
            strokePath {
                moveTo(4f, 5f); horizontalLineTo(20f); verticalLineTo(10f); horizontalLineTo(4f); close()
                moveTo(4f, 14f); horizontalLineTo(20f); verticalLineTo(19f); horizontalLineTo(4f); close()
                moveTo(7.5f, 7.5f); horizontalLineTo(7.6f)
                moveTo(7.5f, 16.5f); horizontalLineTo(7.6f)
            }
        }
    }

    val Bolt: ImageVector by lazy {
        vec("Bolt") {
            strokePath {
                moveTo(13f, 2.5f); lineTo(5f, 13.5f); horizontalLineTo(12f); lineTo(11f, 21.5f); lineTo(19f, 10.5f); horizontalLineTo(12f); close()
            }
        }
    }

    val Tune: ImageVector by lazy {
        vec("Tune") {
            strokePath {
                moveTo(4f, 7f); horizontalLineTo(20f)
                moveTo(4f, 12f); horizontalLineTo(20f)
                moveTo(4f, 17f); horizontalLineTo(20f)
                moveTo(9f, 5f); verticalLineTo(9f)
                moveTo(15f, 10f); verticalLineTo(14f)
                moveTo(11f, 15f); verticalLineTo(19f)
            }
        }
    }

    val Compress: ImageVector by lazy {
        vec("Compress") {
            strokePath {
                moveTo(12f, 3f); verticalLineTo(9f)
                moveTo(9f, 6.5f); lineTo(12f, 9.5f); lineTo(15f, 6.5f)
                moveTo(12f, 21f); verticalLineTo(15f)
                moveTo(9f, 17.5f); lineTo(12f, 14.5f); lineTo(15f, 17.5f)
                moveTo(4f, 12f); horizontalLineTo(20f)
            }
        }
    }

    val VpnKey: ImageVector by lazy {
        vec("VpnKey") {
            strokePath {
                moveTo(7.5f, 15.5f); arcToRelative(3.5f, 3.5f, 0f, true, false, 0.01f, 0f)
                moveTo(10.5f, 12.5f); lineTo(20f, 3f)
                moveTo(17f, 6f); lineTo(19.5f, 8.5f)
                moveTo(14.5f, 8.5f); lineTo(17f, 11f)
            }
        }
    }

    val DarkMode: ImageVector by lazy {
        vec("DarkMode") {
            strokePath {
                moveTo(20f, 14.5f)
                curveTo(18.9f, 15f, 17.7f, 15.2f, 16.5f, 15.2f)
                curveTo(12.2f, 15.2f, 8.8f, 11.8f, 8.8f, 7.5f)
                curveTo(8.8f, 6.3f, 9f, 5.1f, 9.5f, 4f)
                curveTo(6.1f, 5f, 3.8f, 8.2f, 3.8f, 11.9f)
                curveTo(3.8f, 16.5f, 7.5f, 20.2f, 12.1f, 20.2f)
                curveTo(15.8f, 20.2f, 19f, 17.9f, 20f, 14.5f)
                close()
            }
        }
    }

    val LightMode: ImageVector by lazy {
        vec("LightMode") {
            strokePath {
                moveTo(12f, 8f); arcToRelative(4f, 4f, 0f, true, false, 0.01f, 0f)
                moveTo(12f, 2.5f); verticalLineTo(4.5f)
                moveTo(12f, 19.5f); verticalLineTo(21.5f)
                moveTo(2.5f, 12f); horizontalLineTo(4.5f)
                moveTo(19.5f, 12f); horizontalLineTo(21.5f)
                moveTo(5.3f, 5.3f); lineTo(6.7f, 6.7f)
                moveTo(17.3f, 17.3f); lineTo(18.7f, 18.7f)
                moveTo(18.7f, 5.3f); lineTo(17.3f, 6.7f)
                moveTo(6.7f, 17.3f); lineTo(5.3f, 18.7f)
            }
        }
    }

    val FileDownload: ImageVector by lazy {
        vec("FileDownload") {
            strokePath {
                moveTo(12f, 4f); verticalLineTo(15f)
                moveTo(8f, 11f); lineTo(12f, 15f); lineTo(16f, 11f)
                moveTo(4f, 17f); verticalLineTo(19.5f); horizontalLineTo(20f); verticalLineTo(17f)
            }
        }
    }

    val AutoFix: ImageVector by lazy {
        vec("AutoFix") {
            strokePath {
                moveTo(15f, 4f); lineTo(20f, 9f); lineTo(8f, 21f); lineTo(3f, 16f); close()
                moveTo(12.5f, 6.5f); lineTo(17.5f, 11.5f)
                moveTo(6f, 5f); verticalLineTo(8f)
                moveTo(4.5f, 6.5f); horizontalLineTo(7.5f)
            }
        }
    }

    val MenuBook: ImageVector by lazy {
        vec("MenuBook") {
            strokePath {
                moveTo(3f, 5f)
                curveTo(6f, 5f, 9.5f, 5.8f, 12f, 7.5f)
                curveTo(14.5f, 5.8f, 18f, 5f, 21f, 5f)
                verticalLineTo(18.5f)
                curveTo(18f, 18.5f, 14.5f, 19.3f, 12f, 21f)
                curveTo(9.5f, 19.3f, 6f, 18.5f, 3f, 18.5f)
                close()
                moveTo(12f, 7.5f); verticalLineTo(21f)
            }
        }
    }

    val Terminal: ImageVector by lazy {
        vec("Terminal") {
            strokePath {
                moveTo(3.5f, 5f); horizontalLineTo(20.5f); verticalLineTo(19f); horizontalLineTo(3.5f); close()
                moveTo(7f, 9.5f); lineTo(10.5f, 12f); lineTo(7f, 14.5f)
                moveTo(12.5f, 14.5f); horizontalLineTo(16.5f)
            }
        }
    }

    val Search: ImageVector by lazy {
        vec("Search") {
            strokePath {
                moveTo(10.5f, 4.5f); arcToRelative(6f, 6f, 0f, true, false, 0.01f, 0f)
                moveTo(15f, 15f); lineTo(20f, 20f)
            }
        }
    }

    val PushPin: ImageVector by lazy {
        vec("PushPin") {
            strokePath {
                moveTo(9f, 4f); horizontalLineTo(15f)
                moveTo(10f, 4f); lineTo(9f, 11f); lineTo(6.5f, 13.5f); horizontalLineTo(17.5f); lineTo(15f, 11f); lineTo(14f, 4f)
                moveTo(12f, 13.5f); verticalLineTo(21f)
            }
        }
    }
}
