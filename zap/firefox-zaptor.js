// Default prefs for every Firefox profile ZAP/Selenium launches in this image.
// Goal: browser-originated traffic looks like Tor Browser and makes no
// background connections of its own. Selenium still sets the proxy prefs.

// --- Identity: match ZAP's own User-Agent (keep in sync with ZAP_USER_AGENT) ---
// Ignored while resistFingerprinting is on (RFP reports its own UA), but kept
// equal to ZAP_USER_AGENT in case RFP is ever turned off.
pref("general.useragent.override", "Mozilla/5.0 (X11; Linux x86_64; rv:153.0) Gecko/20100101 Firefox/153.0");
pref("intl.accept_languages", "en-US, en");
pref("javascript.use_us_english_locale", true);
// UTC timezone, spoofed screen/fonts, etc. NOTE: with RFP on, Firefox may use
// its own spoofed Tor-Browser-style UA (with the real ESR version) instead of
// the override above. Check the browser UA in ZAP history after a crawl.
pref("privacy.resistFingerprinting", true);

// --- WebRTC: can reveal local IPs and uses UDP outside the proxy ---
pref("media.peerconnection.enabled", false);
pref("media.navigator.enabled", false);
pref("media.peerconnection.ice.default_address_only", true);
pref("media.peerconnection.ice.no_host", true);

// --- No DNS/connections outside the proxy ---
pref("network.trr.mode", 5);                    // DoH off
pref("network.dns.disablePrefetch", true);
pref("network.prefetch-next", false);
pref("network.predictor.enabled", false);
pref("network.http.speculative-parallel-limit", 0);
pref("network.http.http3.enable", false);       // no QUIC/UDP
// ZAP's HTTP/2 upstream client ignores SOCKS and resolves DNS locally, and the
// internal proxies used by the AJAX spider always offer h2. Keep the browser
// on HTTP/1.1 so ZAP forwards with the SOCKS-aware client.
pref("network.http.http2.enabled", false);
pref("network.captive-portal-service.enabled", false);
pref("network.connectivity-service.enabled", false);
pref("geo.enabled", false);

// --- No telemetry, updates, safebrowsing, remote settings ---
pref("toolkit.telemetry.enabled", false);
pref("toolkit.telemetry.unified", false);
pref("datareporting.healthreport.uploadEnabled", false);
pref("datareporting.policy.dataSubmissionEnabled", false);
pref("app.update.enabled", false);
pref("app.update.auto", false);
pref("app.normandy.enabled", false);
pref("app.shield.optoutstudies.enabled", false);
pref("extensions.update.enabled", false);
pref("extensions.getAddons.cache.enabled", false);
pref("browser.safebrowsing.malware.enabled", false);
pref("browser.safebrowsing.phishing.enabled", false);
pref("browser.safebrowsing.downloads.enabled", false);
pref("browser.safebrowsing.downloads.remote.enabled", false);
pref("browser.newtabpage.activity-stream.feeds.telemetry", false);
pref("browser.ping-centre.telemetry", false);
pref("security.OCSP.enabled", 0);               // OCSP would leak visited hosts to CAs (via Tor, but still)
pref("browser.region.network.url", "");
pref("browser.region.update.enabled", false);
