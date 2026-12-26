package info.gluek.passage

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Test

class WhitelistDiagnosticsTest {
    @Test fun routeCheckLineShowsSilencePlanAndAddressKind() {
        val diagnosis = JSONObject(
            """{"checks":[{"route":"http","stages":[
                {"stage":"tcp","ok":true,"ms":100,"addr":"pinned"},
                {"stage":"tls","ok":false,"ms":5000,"error":"timeout","addr":"pinned","tls_bytes":0},
                {"stage":"tls-split","ok":true,"ms":90,"addr":"pinned","plan":"tlsfrag:1"},
                {"stage":"data","ok":false,"ms":8000,"error":"timeout","addr":"resolved-v4"}]}]}"""
        )
        assertEquals(
            "http: tcp ok 100ms [pinned], tls timeout, got 0B, tls-split tlsfrag:1 ok 90ms, data timeout [resolved-v4]\n",
            StatusText.routeChecks(diagnosis)
        )
    }

    @Test fun processExitCarriesMemory() {
        val out = Diagnostics.addExitMemory(JSONObject(), 125, 98_304, 131_072)
        assertEquals(125, out.getInt("importance"))
        assertEquals(98_304, out.getLong("pss_kb"))
        assertEquals(131_072, out.getLong("rss_kb"))
    }

    @Test fun siteExitsSurviveReportRedaction() {
        val text = """{"site_exits":[{"site":3,"via":"tunnel-only","route":"tunnel:al","from":"2026-01-02T07:20:00Z","to":"2026-01-02T07:30:00Z","connections":14}]}"""
        val report = JSONObject(text)
        StatusText.redactReportValue(report) { Diagnostics.reportText(it, emptyList()) }
        StatusText.redactReportValue(report) { Diagnostics.reportText(it, null) }
        assertEquals(JSONObject(text).toString(), report.toString())
    }
}
