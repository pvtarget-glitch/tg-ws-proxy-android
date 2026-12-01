package com.amurcanov.tgwsproxy

import org.junit.Assert.*
import org.junit.Test

class UpdateSelectionTest {
    @Test fun prefersArm64AndFallsBackToUniversal() {
        assertEquals(listOf("tg-ws-proxy-android-1.2.6.1-v8a-minsdk24.apk",
            "tg-ws-proxy-android-1.2.6.1-v7a-minsdk21.apk",
            "tg-ws-proxy-android-1.2.6.1-universal.apk"),
            assetNames("v1.2.6.1", listOf("arm64-v8a", "armeabi-v7a"), 31))
    }
    @Test fun respectsSdkAndAbi() {
        assertEquals(listOf("tg-ws-proxy-android-1.2.6.1-v7a-minsdk21.apk",
            "tg-ws-proxy-android-1.2.6.1-universal.apk"),
            assetNames("v1.2.6.1", listOf("armeabi-v7a"), 23))
        assertTrue(assetNames("v1.2.6.1", listOf("x86_64"), 35).isEmpty())
        assertTrue(assetNames("v1.2.6.1-rc1", listOf("arm64-v8a"), 31).isEmpty())
    }
    @Test fun stableSupersedesSameVersionRc() {
        assertTrue(isNewerVersion("1.2.6.0-rc6", "v1.2.6.0"))
        assertTrue(isNewerVersion("1.2.6.0", "v1.2.6.1"))
        assertFalse(isNewerVersion("1.2.6.1", "v1.2.6.0"))
        assertFalse(isNewerVersion("1.2.6.1", "v1.2.6.1"))
    }
}
