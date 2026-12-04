package com.amurcanov.tgwsproxy

import org.junit.Assert.*
import org.junit.Test

class UpdateSelectionTest {
    @Test fun acceptsOnlyTheExpectedStableReleasePage() {
        val page = "$UPDATE_REPO_URL/releases/tag/v1.2.7.2"
        assertEquals(page, validatedReleaseUrl("v1.2.7.2", page))
        assertNull(validatedReleaseUrl("v1.2.7.2", "https://example.org/"))
        assertNull(validatedReleaseUrl("v1.2.7.2", "$UPDATE_REPO_URL/releases/download/v1.2.7.2/app.apk"))
        assertNull(validatedReleaseUrl("v1.2.7.2-rc1", "$UPDATE_REPO_URL/releases/tag/v1.2.7.2-rc1"))
        assertNull(validatedReleaseUrl("v1.2.7.2", "$UPDATE_REPO_URL/releases/tag/v1.2.7.1"))
    }
    @Test fun stableSupersedesSameVersionRc() {
        assertTrue(isNewerVersion("1.2.6.0-rc6", "v1.2.6.0"))
        assertTrue(isNewerVersion("1.2.6.0", "v1.2.6.1"))
        assertFalse(isNewerVersion("1.2.6.1", "v1.2.6.0"))
        assertFalse(isNewerVersion("1.2.6.1", "v1.2.6.1"))
    }
}
