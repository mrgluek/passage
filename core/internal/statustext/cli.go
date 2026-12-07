package statustext

// cliTexts are the labels of passage-cli's status block.
var cliTexts = map[string]map[string]string{
	"en": {
		"cli_header":        "Passage %[1]s · SOCKS5 %[2]s",
		"cli_status":        "Status",
		"cli_routes":        "Routes",
		"cli_tunnel":        "Tunnel",
		"cli_traffic":       "Traffic",
		"cli_traffic_value": "%[1]d open · %[2]d connections · up %[3]s · down %[4]s",
	},
	"ru": {
		"cli_header":        "Passage %[1]s · SOCKS5 %[2]s",
		"cli_status":        "Состояние",
		"cli_routes":        "Маршруты",
		"cli_tunnel":        "Туннель",
		"cli_traffic":       "Трафик",
		"cli_traffic_value": "открыто %[1]d · соединений %[2]d · отправлено %[3]s · получено %[4]s",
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
