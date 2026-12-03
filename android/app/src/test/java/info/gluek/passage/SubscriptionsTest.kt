package info.gluek.passage

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class SubscriptionsTest {
    @Test fun inviteTakeoverNoticeIsOnlyForTrustedAuthor() {
        assertEquals(listOf(R.string.sub_trusted, R.string.sub_takeover), Subscriptions.inviteSignerResources("trusted_author"))
        for (signature in listOf("unknown_signer", "", "unsigned")) {
            assertEquals(listOf(R.string.sub_unknown), Subscriptions.inviteSignerResources(signature))
        }
    }

    @Test fun closedRowUsesPublicMetadata() {
        assertTrue(Subscriptions.isClosed(JSONObject("""{"closed":true,"last_error":"network"}""")))
        assertFalse(Subscriptions.isClosed(JSONObject()))
        assertFalse(Subscriptions.isClosed(JSONObject("""{"closed":false}""")))
    }

    @Test fun routeChangesCountIdsRatherThanTypesOrPriorities() {
        val before = JSONObject("""{"routes":[{"id":"a","type":"wss","priority":10},{"id":"b","type":"wss"}]}""")
        val after = JSONObject("""{"routes":[{"id":"b","type":"wss","priority":20},{"id":"c","type":"wss"}]}""")
        assertEquals(1 to 1, Subscriptions.delta(before, after))
        assertEquals(0 to 0, Subscriptions.delta(after, after))
        assertEquals(0 to 2, Subscriptions.delta(after, JSONObject()))
    }

    @Test fun noticeEncodingAcceptsLegacyAndRejectsInvalidValues() {
        val notice = Subscriptions.Notice(1, 3, 1234567890000L)
        assertEquals("1,3,1234567890000", notice.encode())
        assertEquals(notice, Subscriptions.decodeNotice(notice.encode()))
        assertEquals(Subscriptions.Notice(1, 3), Subscriptions.decodeNotice("1,3"))
        assertEquals("1,3", Subscriptions.Notice(1, 3).encode())
        assertNull(Subscriptions.decodeNotice("1,3")!!.clock())
        assertTrue(Subscriptions.decodeNotice("1,3")!!.stale(0L))
        assertFalse(Subscriptions.Notice(1, 3, 1000L).stale(1000L + 23L * 3600_000))
        assertTrue(Subscriptions.Notice(1, 3, 1000L).stale(1000L + 25L * 3600_000))
        for (value in listOf("", "1", "-1,0", "a,1", "0,0,bad", "1,2,0", "1,2,3,4")) {
            assertNull(value, Subscriptions.decodeNotice(value))
        }
        val zone = java.util.TimeZone.getDefault()
        try {
            java.util.TimeZone.setDefault(java.util.TimeZone.getTimeZone("GMT+03:00"))
            assertEquals("03:00", Subscriptions.Notice(1, 0, 86400000L).clock())
        } finally { java.util.TimeZone.setDefault(zone) }
    }

    @Test fun closingRefreshHasRemovalNoticeAndMetadataDoesNotReplaceIt() {
        val before = JSONObject("""{"routes":[{"id":"a"},{"id":"b"},{"id":"c"}]}""")
        val closed = JSONObject("""{"subscriptions":[{"closed":true}],"routes":[]}""")
        assertEquals(Subscriptions.Notice(0, 3, 42L), Subscriptions.refreshNotice(before, closed, 42L))
        val metadata = JSONObject(before.toString()).put("last_error", "unchanged")
        assertNull(Subscriptions.refreshNotice(before, metadata, 43L))
        assertNull(Subscriptions.refreshNotice(before, before, 43L))
    }

    @Test fun sharedRoutesAreCountedWithoutAFetchError() {
        val owner = JSONObject("""{"id":"aaaa","route_ids":["x"]}""")
        val other = JSONObject("""{"id":"bbbb","last_error":"","collided_routes":[{"id":"x"},{"id":"y"}]}""")
        assertEquals(1, Subscriptions.sharedRoutes(other, listOf(owner, other)))
        assertEquals(0, Subscriptions.sharedRoutes(other, listOf(other)))
        assertEquals(0, Subscriptions.sharedRoutes(owner, listOf(owner, other)))
        assertEquals(3, Subscriptions.sharedRoutes(JSONObject("""{"shared":3}"""), emptyList()))
    }

    @Test fun ownershipUsesExactRouteIds() {
        val config = JSONObject("""{"subscriptions":[{"name":"Example","route_ids":["abc"]}]}""")
        assertEquals("Example", Subscriptions.owner(config, "abc"))
        assertEquals("", Subscriptions.owner(config, "ab"))
        assertEquals("", Subscriptions.owner(config, "manual"))
    }

    @Test fun refreshErrorsAndUnchangedAreMapped() {
        assertNull(Subscriptions.errorResource(""))
        assertNull(Subscriptions.errorResource("unchanged"))
        val codes = listOf("network", "http", "size", "decrypt", "signature", "rollback", "collision", "required")
        assertEquals(codes.size, codes.map { Subscriptions.errorResource(it) }.toSet().size)
        assertEquals(R.string.sub_error_network, Subscriptions.errorResource("unexpected"))
    }

    @Test fun subscriptionSecretsAreRedacted() {
        val text = Diagnostics.redact("""{"read_key":"throwaway-secret","signer":"throwaway-signer","sources":["https://example.org/sub"]}""")
        assertFalse(text.contains("throwaway-secret"))
        assertFalse(text.contains("throwaway-signer"))
        assertFalse(text.contains("example.org"))
    }
}

class SubscriptionNameTest {
    @org.junit.Test fun stripsControlsAndLimitsCodePoints() {
        val emoji = "\uD83D\uDE42"
        val name = "Ex\nam\u202eple\u2028\u0000" + emoji.repeat(58)
        org.junit.Assert.assertEquals("Example" + emoji.repeat(57), Subscriptions.displayName(name))
    }
}

class SubscriptionsFreshFailureTest {
    private val now = 1_000_000L

    @org.junit.Test fun recentUpdateHidesAnUnreachableSourceError() {
        org.junit.Assert.assertTrue(Subscriptions.freshNetworkFailure("network", now - 3600, now))
        org.junit.Assert.assertTrue(Subscriptions.freshNetworkFailure("timeout", now - 3600, now))
        org.junit.Assert.assertFalse(Subscriptions.freshNetworkFailure("network", now - 25 * 3600, now))
        org.junit.Assert.assertFalse(Subscriptions.freshNetworkFailure("network", 0, now))
        org.junit.Assert.assertFalse(Subscriptions.freshNetworkFailure("signature", now - 3600, now))
        org.junit.Assert.assertFalse(Subscriptions.freshNetworkFailure("unchanged", now - 3600, now))
    }
}

class SubscriptionsShareTest {
    @org.junit.Test fun shareNeedsAKeptInviteAndAnOpenSubscription() {
        val kept = org.json.JSONObject().put("id", "a").put("invite", "passage://add#v2.AAAA")
        org.junit.Assert.assertTrue(Subscriptions.canShare(kept))
        org.junit.Assert.assertFalse(Subscriptions.canShare(org.json.JSONObject().put("id", "a")))
        org.junit.Assert.assertFalse(Subscriptions.canShare(org.json.JSONObject(kept.toString()).put("closed", true)))
    }

    @org.junit.Test fun routerAnswerBecomesAShareOrNothing() {
        val ok = Subscriptions.parseShare(org.json.JSONObject("""{"invite":"passage://add#v2.AAAA","qr":["101","010","101"]}"""))!!
        org.junit.Assert.assertEquals("passage://add#v2.AAAA", ok.invite)
        org.junit.Assert.assertEquals(3, ok.qr.size)
        org.junit.Assert.assertTrue(Subscriptions.parseShare(org.json.JSONObject("""{"invite":"x"}"""))!!.qr.isEmpty())
        org.junit.Assert.assertNull(Subscriptions.parseShare(org.json.JSONObject("""{"error":"no_invite"}""")))
        org.junit.Assert.assertNull(Subscriptions.parseShare(org.json.JSONObject("{}")))
    }

    @org.junit.Test fun qrPixelsHaveAQuietZoneAndScaledModules() {
        val (size, px) = Subscriptions.qrPixels(listOf("10", "01"), 2)
        org.junit.Assert.assertEquals((2 + 8) * 2, size)
        org.junit.Assert.assertEquals(size * size, px.size)
        val black = 0xFF000000.toInt()
        org.junit.Assert.assertEquals(-1, px[0])
        // Module (0,0) is dark: four quiet modules of scale 2 in, two pixels wide and high.
        for (dy in 0..1) for (dx in 0..1) org.junit.Assert.assertEquals(black, px[(8 + dy) * size + 8 + dx])
        org.junit.Assert.assertEquals(-1, px[8 * size + 10])
        org.junit.Assert.assertEquals(black, px[10 * size + 10])
    }
}
