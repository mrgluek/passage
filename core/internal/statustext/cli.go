package statustext

// cliTexts are the labels of passage-cli's status block.
var cliTexts = map[string]map[string]string{
	"en": {
		"cli_header":           "Passage %[1]s · SOCKS5 %[2]s",
		"cli_status":           "Status",
		"cli_routes":           "Routes",
		"cli_tunnel":           "Tunnel",
		"cli_traffic":          "Traffic",
		"cli_traffic_value":    "%[1]d open · %[2]d connections · up %[3]s · down %[4]s",
		"cli_stale":            "Refresh",
		"cli_stale_days_one":   "not refreshed for %[1]d day",
		"cli_stale_days_other": "not refreshed for %[1]d days",
		"cli_stale_sub_one":    "%[1]s for %[2]d day",
		"cli_stale_sub_other":  "%[1]s for %[2]d days",
		"cli_stale_list":       "not refreshed: %[1]s",
		"cli_stale_line":       "Routes %[1]s. Check the connection; restarting passage-cli with -subscribe-refresh tries at once. If that does not help, ask the person who gave you the subscription.",
	},
	"ru": {
		"cli_header":           "Passage %[1]s · SOCKS5 %[2]s",
		"cli_status":           "Состояние",
		"cli_routes":           "Маршруты",
		"cli_tunnel":           "Туннель",
		"cli_traffic":          "Трафик",
		"cli_traffic_value":    "открыто %[1]d · соединений %[2]d · отправлено %[3]s · получено %[4]s",
		"cli_stale":            "Обновление",
		"cli_stale_days_one":   "не обновлялись %[1]d день",
		"cli_stale_days_few":   "не обновлялись %[1]d дня",
		"cli_stale_days_many":  "не обновлялись %[1]d дней",
		"cli_stale_days_other": "не обновлялись %[1]d дня",
		"cli_stale_sub_one":    "%[1]s — %[2]d день",
		"cli_stale_sub_few":    "%[1]s — %[2]d дня",
		"cli_stale_sub_many":   "%[1]s — %[2]d дней",
		"cli_stale_sub_other":  "%[1]s — %[2]d дня",
		"cli_stale_list":       "не обновлялись: %[1]s",
		"cli_stale_line":       "Маршруты %[1]s. Проверьте подключение; перезапуск passage-cli с -subscribe-refresh попробует сразу. Если не поможет, напишите тому, кто дал вам подписку.",
	},
}

// CLITable is Table plus the labels of passage-cli's status block.
func CLITable(lang string) Tr {
	out := Tr(Table(lang))
	for k, v := range cliTexts["en"] {
		out[k] = v
	}
	for k, v := range cliTexts[lang] {
		out[k] = v
	}
	return out
}
