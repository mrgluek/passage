package info.gluek.passage

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class LinkImporterTest {
    @Test
    fun everyReasonOfTheCoreHasItsOwnText() {
        val codes = listOf("not_a_link", "damaged", "newer", "untrusted", "needs_invite", "route_limit", "closed")
        assertEquals(codes.size, codes.mapNotNull { LinkImporter.errorResource(it) }.toSet().size)
    }

    @Test
    fun otherErrorsKeepTheirWords() {
        assertNull(LinkImporter.errorResource(""))
        assertNull(LinkImporter.errorResource("unknown"))
    }
}
