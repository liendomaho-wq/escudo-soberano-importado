package ve.soberania.escudo.domain.blocklist

enum class BlocklistCategory(
    val source: String,
    val assetName: String,
    val displayName: String,
    val prefKey: String
) {
    ADS(
        source = "DEFAULT_ADS",
        assetName = "blocklists/ads.txt",
        displayName = "Publicidad invasiva",
        prefKey = "blocklist_category_ads"
    ),
    TRACKERS(
        source = "DEFAULT_TRACKERS",
        assetName = "blocklists/trackers.txt",
        displayName = "Rastreadores y telemetría",
        prefKey = "blocklist_category_trackers"
    ),
    MALWARE(
        source = "DEFAULT_MALWARE",
        assetName = "blocklists/malware.txt",
        displayName = "Malware y spyware",
        prefKey = "blocklist_category_malware"
    ),
    PHISHING(
        source = "DEFAULT_PHISHING",
        assetName = "blocklists/phishing.txt",
        displayName = "Phishing y estafas",
        prefKey = "blocklist_category_phishing"
    );

    companion object {
        fun fromSource(source: String): BlocklistCategory? {
            return entries.firstOrNull { it.source == source }
        }
    }
}
