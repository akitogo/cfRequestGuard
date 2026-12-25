<cfabort>
<!--- cfRequestGuard example config. JSON between the braces, edit nothing else.
      Generic rules only: anything specific to one site belongs in that
      application's own requestguard.json.cfm, not in this package.
{
    "mode": "shadow",
    "note": "mode: shadow logs every decision as SHADOW ... and enforces nothing; switch to enforce once the log looks right. Rules that carry their own mode: shadow stay reported-only after the global switch; delete that key per rule to enforce it. See README, Shadow and enforce",
    "secret": "env:REQUESTGUARD_SECRET",
    "logFile": "requestguard",
    "trustedProxies": [],
    "internalNetworks": [ "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8" ],
    "store": { "type": "memory", "maxEntries": 20000 },
    "sinks": [ { "type": "log", "file": "requestguard" } ],

    "lists": {
        "cloudASN": {
            "note": "hosting networks you see scraping from, one ipverse URL per ASN: https://raw.githubusercontent.com/ipverse/asn-ip/master/as/<ASN>/ipv4-aggregated.txt . Which ASNs is a per-site decision; the seed file carries the last good copy",
            "seed": "/config/requestguard/cloud-asn.txt",
            "format": "cidr-lines", "minEntries": 500, "refreshHours": 24,
            "sources": []
        },
        "googleCrawler": {
            "format": "google-json", "minEntries": 400, "refreshHours": 24,
            "sources": [
                "https://developers.google.com/static/search/apis/ipranges/googlebot.json",
                "https://developers.google.com/static/search/apis/ipranges/special-crawlers.json",
                "https://developers.google.com/static/search/apis/ipranges/user-triggered-fetchers-google.json"
            ]
        },
        "bingCrawler":   { "format": "google-json", "minEntries": 20, "sources": [ "https://www.bing.com/toolbox/bingbot.json" ] },
        "appleCrawler":  { "format": "google-json", "minEntries": 20, "sources": [ "https://search.developer.apple.com/applebot.json" ] },
        "openaiCrawler": { "format": "google-json", "minEntries": 5,  "sources": [ "https://openai.com/searchbot.json", "https://openai.com/chatgpt-user.json" ] }
    },

    "bots": [
        { "name": "googlebot", "category": "search", "ua": "Googlebot|GoogleOther|Google-InspectionTool|Google-Extended|Google-CloudVertexBot|Google-Safety|APIs-Google|AdsBot-Google|Mediapartners-Google", "verify": { "ipList": "googleCrawler", "maxAgeDays": 30 } },
        { "name": "lighthouse", "category": "monitor", "ua": "Chrome-Lighthouse", "verify": { "ipList": "googleCrawler" } },
        { "name": "bingbot",   "category": "search", "ua": "bingbot",  "verify": { "ipList": "bingCrawler" } },
        { "name": "applebot",  "category": "search", "ua": "Applebot", "verify": { "ipList": "appleCrawler" } },
        { "name": "openai",    "category": "ai",     "ua": "OAI-SearchBot|ChatGPT-User", "verify": { "ipList": "openaiCrawler" } },
        { "name": "search-other", "category": "search",  "ua": "EcosiaBot|DuckDuckBot|DuckAssistBot|Slurp|Baiduspider|YandexBot" },
        { "name": "social",       "category": "social",  "ua": "facebookexternalhit|meta-webindexer|Twitterbot|LinkedInBot|TikTokSpider" },
        { "name": "ai-other",     "category": "ai",      "ua": "Amazonbot|PerplexityBot" },
        { "name": "archive",      "category": "archive", "ua": "archive\\.org_bot", "verify": { "rdns": "\\.archive\\.org$", "ranges": [ "204.62.248.0/23" ] } },
        { "name": "monitor",      "category": "monitor", "ua": "UptimeRobot|StatusCake|Pingdom|Site24x7" }
    ],

    "challenge": { "cookie": "rg_c", "maxAgeSeconds": 86400, "bindToIP": true, "secure": true, "title": "Checking your browser" },
    "strikes":   { "threshold": 10, "windowSeconds": 60, "banSeconds": 3600 },

    "rules": [
        { "name": "health-check", "action": "allow", "when": { "path": "^/health$" } },

        { "name": "header-signature-example", "action": "deny",
          "note": "placeholder showing headerPresent / headerEquals / headerNot / headerMissing; replace with signatures from your own logs (a curated set is available on request, see README)",
          "when": { "headerPresent": [ "x-scraper-sdk" ] } },

        { "name": "fake-googlebot", "action": "deny",
          "when": { "claimsBot": "googlebot", "spoofedBot": true } },

        { "name": "spoofed-bot", "action": "deny", "mode": "shadow",
          "note": "other verifiable bots; watch first, remove mode to enforce",
          "when": { "spoofedBot": true } },

        { "name": "forged-forwarding-bot-claim", "action": "deny", "unless": [ "verifiedBot" ],
          "note": "behind a proxy that consumes X-Forwarded-For, a surviving forwarding header was supplied by the client; a bot claim on top of it is forged",
          "when": { "claimsBot": "any", "any": [ { "headerPresent": [ "x-forwarded-for" ] }, { "header": { "forwarded": "," } } ] } },

        { "name": "devtools", "action": "ignore",
          "when": { "path": "com\\.chrome\\.devtools\\.json|\\.css\\.map" } },

        { "name": "exploit-probe", "action": "deny", "strike": 10, "mode": "shadow", "unless": [ "trustedBot", "internalIP", "ipList:googleCrawler" ],
          "note": "vulnerability scans: paths, SQL injection and tools that no visitor of a CFML site produces. Remove the .php line if this application serves PHP. Replay your own access logs before removing mode: strike 10 bans on the first hit. Only path, query and headers are inspected here, form fields by exploit-probe-form below; neither replaces parameterised queries or a WAF. See README, Exploit probes",
          "when": { "any": [
              { "path": "/\\.(env|git/|svn/|aws/|ssh/|docker/|kube/|vscode/|npmrc|pypirc|netrc|htpasswd|dev\\.vars)|\\.(sql|env|pem|bak)(\\.(gz|zip|bz2))?$" },
              { "path": "\\.php[0-9]?(/|$)|/wp-(admin|includes)(/|$)|/wp-config\\." },
              { "path": "/(phpunit|phpmyadmin|cgi-bin|boaform|HNAP1|_ignition|geoserver)(/|$)|^/actuator(/|$)|/manager/html|/CFIDE/(administrator|adminapi|componentutils)" },
              { "query": "(\\$|%24)(\\{|%7b)jndi|etc(/|%2f)passwd|(\\.\\.(/|%2f)){2}|(<|%3c)script|/bin/(ba)?sh" },
              { "query": "information_schema|xp_cmdshell|(sleep|benchmark)(\\(|%28)[0-9]|(extractvalue|updatexml)(\\(|%28)|waitfor(\\+|%(?:20|09|0[a-d]|a0|c2%a0)|(?>(?:/|%2f)(?:\\*|%2a)(?!(?:!|%21))[^&]{0,60}?(?:\\*|%2a)(?:/|%2f))|(?:/|%2f)(?:\\*|%2a)(?:!|%21)[0-9]{0,6}+|(?:\\*|%2a)(?:/|%2f)){1,8}+delay" },
              { "query": "union(\\+|%(?:20|09|0[a-d]|a0|c2%a0)|(?>(?:/|%2f)(?:\\*|%2a)(?!(?:!|%21))[^&]{0,60}?(?:\\*|%2a)(?:/|%2f))|(?:/|%2f)(?:\\*|%2a)(?:!|%21)[0-9]{0,6}+|(?:\\*|%2a)(?:/|%2f)){1,8}+(all(\\+|%(?:20|09|0[a-d]|a0|c2%a0)|(?>(?:/|%2f)(?:\\*|%2a)(?!(?:!|%21))[^&]{0,60}?(?:\\*|%2a)(?:/|%2f))|(?:/|%2f)(?:\\*|%2a)(?:!|%21)[0-9]{0,6}+|(?:\\*|%2a)(?:/|%2f)){1,8}+)?select(\\+|%(?:20|09|0[a-d]|a0|c2%a0)|(?>(?:/|%2f)(?:\\*|%2a)(?!(?:!|%21))[^&]{0,60}?(?:\\*|%2a)(?:/|%2f))|(?:/|%2f)(?:\\*|%2a)(?:!|%21)[0-9]{0,6}+|(?:\\*|%2a)(?:/|%2f)){1,8}+(null|[0-9(]|%(?:25){0,3}27|%28|[^&]{0,300}(,|%2c|from(\\+|%(?:20|09|0[a-d]|a0|c2%a0)|(?>(?:/|%2f)(?:\\*|%2a)(?!(?:!|%21))[^&]{0,60}?(?:\\*|%2a)(?:/|%2f))|(?:/|%2f)(?:\\*|%2a)(?:!|%21)[0-9]{0,6}+|(?:\\*|%2a)(?:/|%2f))))" },
              { "query": "[0-9](\\)|%29){0,5}(\\+|%(?:20|09|0[a-d]|a0|c2%a0)|(?>(?:/|%2f)(?:\\*|%2a)(?!(?:!|%21))[^&]{0,60}?(?:\\*|%2a)(?:/|%2f))|(?:/|%2f)(?:\\*|%2a)(?:!|%21)[0-9]{0,6}+|(?:\\*|%2a)(?:/|%2f)){1,8}+(or|and)(\\+|%(?:20|09|0[a-d]|a0|c2%a0)|(?>(?:/|%2f)(?:\\*|%2a)(?!(?:!|%21))[^&]{0,60}?(?:\\*|%2a)(?:/|%2f))|(?:/|%2f)(?:\\*|%2a)(?:!|%21)[0-9]{0,6}+|(?:\\*|%2a)(?:/|%2f)){1,8}+(\\(|%28){0,5}(?<n>[0-9]{1,8}+)(\\+|%(?:20|09|0[a-d]|a0|c2%a0)|(?>(?:/|%2f)(?:\\*|%2a)(?!(?:!|%21))[^&]{0,60}?(?:\\*|%2a)(?:/|%2f))|(?:/|%2f)(?:\\*|%2a)(?:!|%21)[0-9]{0,6}+|(?:\\*|%2a)(?:/|%2f)){0,8}+(=|%3d)(\\+|%(?:20|09|0[a-d]|a0|c2%a0)|(?>(?:/|%2f)(?:\\*|%2a)(?!(?:!|%21))[^&]{0,60}?(?:\\*|%2a)(?:/|%2f))|(?:/|%2f)(?:\\*|%2a)(?:!|%21)[0-9]{0,6}+|(?:\\*|%2a)(?:/|%2f)){0,8}+(\\(|%28){0,5}\\k<n>(?![0-9])" },
              { "query": "('|%(?:25){0,3}27|\"|%(?:25){0,3}22)(\\)|%29){0,5}(\\+|%(?:20|09|0[a-d]|a0|c2%a0)|(?>(?:/|%2f)(?:\\*|%2a)(?!(?:!|%21))[^&]{0,60}?(?:\\*|%2a)(?:/|%2f))|(?:/|%2f)(?:\\*|%2a)(?:!|%21)[0-9]{0,6}+|(?:\\*|%2a)(?:/|%2f)){0,8}+(or|and|\\|\\||%7c%7c|%26%26)(\\+|%(?:20|09|0[a-d]|a0|c2%a0)|(?>(?:/|%2f)(?:\\*|%2a)(?!(?:!|%21))[^&]{0,60}?(?:\\*|%2a)(?:/|%2f))|(?:/|%2f)(?:\\*|%2a)(?:!|%21)[0-9]{0,6}+|(?:\\*|%2a)(?:/|%2f)){1,8}+(not(\\+|%(?:20|09|0[a-d]|a0|c2%a0)|(?>(?:/|%2f)(?:\\*|%2a)(?!(?:!|%21))[^&]{0,60}?(?:\\*|%2a)(?:/|%2f))|(?:/|%2f)(?:\\*|%2a)(?:!|%21)[0-9]{0,6}+|(?:\\*|%2a)(?:/|%2f)){1,8}+)?((\\(|%28)|('|%(?:25){0,3}27|\"|%(?:25){0,3}22)){0,5}[a-z0-9_]{1,20}(('|%(?:25){0,3}27|\"|%(?:25){0,3}22)|(\\)|%29)){0,5}(\\+|%(?:20|09|0[a-d]|a0|c2%a0)|(?>(?:/|%2f)(?:\\*|%2a)(?!(?:!|%21))[^&]{0,60}?(?:\\*|%2a)(?:/|%2f))|(?:/|%2f)(?:\\*|%2a)(?:!|%21)[0-9]{0,6}+|(?:\\*|%2a)(?:/|%2f)){0,8}+(=|%3d|<|>|%3c|%3e|like(\\+|%(?:20|09|0[a-d]|a0|c2%a0)|(?>(?:/|%2f)(?:\\*|%2a)(?!(?:!|%21))[^&]{0,60}?(?:\\*|%2a)(?:/|%2f))|(?:/|%2f)(?:\\*|%2a)(?:!|%21)[0-9]{0,6}+|(?:\\*|%2a)(?:/|%2f)){1,8}+('|%(?:25){0,3}27|\"|%(?:25){0,3}22))" },
              { "query": "(('|%(?:25){0,3}27|\"|%(?:25){0,3}22)|[0-9]|(\\)|%29))(\\+|%(?:20|09|0[a-d]|a0|c2%a0)|(?>(?:/|%2f)(?:\\*|%2a)(?!(?:!|%21))[^&]{0,60}?(?:\\*|%2a)(?:/|%2f))|(?:/|%2f)(?:\\*|%2a)(?:!|%21)[0-9]{0,6}+|(?:\\*|%2a)(?:/|%2f)){1,8}+order(\\+|%(?:20|09|0[a-d]|a0|c2%a0)|(?>(?:/|%2f)(?:\\*|%2a)(?!(?:!|%21))[^&]{0,60}?(?:\\*|%2a)(?:/|%2f))|(?:/|%2f)(?:\\*|%2a)(?:!|%21)[0-9]{0,6}+|(?:\\*|%2a)(?:/|%2f)){1,8}+by(\\+|%(?:20|09|0[a-d]|a0|c2%a0)|(?>(?:/|%2f)(?:\\*|%2a)(?!(?:!|%21))[^&]{0,60}?(?:\\*|%2a)(?:/|%2f))|(?:/|%2f)(?:\\*|%2a)(?:!|%21)[0-9]{0,6}+|(?:\\*|%2a)(?:/|%2f)){1,8}+[0-9]{1,3}(\\+|%(?:20|09|0[a-d]|a0|c2%a0)|(?>(?:/|%2f)(?:\\*|%2a)(?!(?:!|%21))[^&]{0,60}?(?:\\*|%2a)(?:/|%2f))|(?:/|%2f)(?:\\*|%2a)(?:!|%21)[0-9]{0,6}+|(?:\\*|%2a)(?:/|%2f)){0,8}+(--|%23)" },
              { "ua": "sqlmap|sqlninja|havij|nikto|nuclei|acunetix|netsparker|wpscan|joomscan|dirbuster|gobuster|feroxbuster|wfuzz|\\bffuf\\b|commix|xsstrike" }
          ] } },

        { "name": "exploit-probe-form", "action": "deny", "strike": false, "mode": "shadow", "unless": [ "trustedBot", "internalIP" ],
          "note": "SQL injection sent through a form: the SQL patterns of exploit-probe, applied to every submitted field, plus statements appended after a semicolon. The log names the field, never its content. People type anything into a search or message box, so read the hits before removing mode, and keep strike false until you are sure. JSON bodies are not covered. See README, Injection through forms",
          "when": { "any": [
              { "form": "information_schema|xp_cmdshell|(sleep|benchmark)(\\(|%28)[0-9]|(extractvalue|updatexml)(\\(|%28)|waitfor(\\+|%(?:20|09|0[a-d]|a0|c2%a0)|(?>(?:/|%2f)(?:\\*|%2a)(?!(?:!|%21))[^&]{0,60}?(?:\\*|%2a)(?:/|%2f))|(?:/|%2f)(?:\\*|%2a)(?:!|%21)[0-9]{0,6}+|(?:\\*|%2a)(?:/|%2f)){1,8}+delay" },
              { "form": "union(\\+|%(?:20|09|0[a-d]|a0|c2%a0)|(?>(?:/|%2f)(?:\\*|%2a)(?!(?:!|%21))[^&]{0,60}?(?:\\*|%2a)(?:/|%2f))|(?:/|%2f)(?:\\*|%2a)(?:!|%21)[0-9]{0,6}+|(?:\\*|%2a)(?:/|%2f)){1,8}+(all(\\+|%(?:20|09|0[a-d]|a0|c2%a0)|(?>(?:/|%2f)(?:\\*|%2a)(?!(?:!|%21))[^&]{0,60}?(?:\\*|%2a)(?:/|%2f))|(?:/|%2f)(?:\\*|%2a)(?:!|%21)[0-9]{0,6}+|(?:\\*|%2a)(?:/|%2f)){1,8}+)?select(\\+|%(?:20|09|0[a-d]|a0|c2%a0)|(?>(?:/|%2f)(?:\\*|%2a)(?!(?:!|%21))[^&]{0,60}?(?:\\*|%2a)(?:/|%2f))|(?:/|%2f)(?:\\*|%2a)(?:!|%21)[0-9]{0,6}+|(?:\\*|%2a)(?:/|%2f)){1,8}+(null|[0-9(]|%(?:25){0,3}27|%28|[^&]{0,300}(,|%2c|from(\\+|%(?:20|09|0[a-d]|a0|c2%a0)|(?>(?:/|%2f)(?:\\*|%2a)(?!(?:!|%21))[^&]{0,60}?(?:\\*|%2a)(?:/|%2f))|(?:/|%2f)(?:\\*|%2a)(?:!|%21)[0-9]{0,6}+|(?:\\*|%2a)(?:/|%2f))))" },
              { "form": "[0-9](\\)|%29){0,5}(\\+|%(?:20|09|0[a-d]|a0|c2%a0)|(?>(?:/|%2f)(?:\\*|%2a)(?!(?:!|%21))[^&]{0,60}?(?:\\*|%2a)(?:/|%2f))|(?:/|%2f)(?:\\*|%2a)(?:!|%21)[0-9]{0,6}+|(?:\\*|%2a)(?:/|%2f)){1,8}+(or|and)(\\+|%(?:20|09|0[a-d]|a0|c2%a0)|(?>(?:/|%2f)(?:\\*|%2a)(?!(?:!|%21))[^&]{0,60}?(?:\\*|%2a)(?:/|%2f))|(?:/|%2f)(?:\\*|%2a)(?:!|%21)[0-9]{0,6}+|(?:\\*|%2a)(?:/|%2f)){1,8}+(\\(|%28){0,5}(?<n>[0-9]{1,8}+)(\\+|%(?:20|09|0[a-d]|a0|c2%a0)|(?>(?:/|%2f)(?:\\*|%2a)(?!(?:!|%21))[^&]{0,60}?(?:\\*|%2a)(?:/|%2f))|(?:/|%2f)(?:\\*|%2a)(?:!|%21)[0-9]{0,6}+|(?:\\*|%2a)(?:/|%2f)){0,8}+(=|%3d)(\\+|%(?:20|09|0[a-d]|a0|c2%a0)|(?>(?:/|%2f)(?:\\*|%2a)(?!(?:!|%21))[^&]{0,60}?(?:\\*|%2a)(?:/|%2f))|(?:/|%2f)(?:\\*|%2a)(?:!|%21)[0-9]{0,6}+|(?:\\*|%2a)(?:/|%2f)){0,8}+(\\(|%28){0,5}\\k<n>(?![0-9])" },
              { "form": "('|%(?:25){0,3}27|\"|%(?:25){0,3}22)(\\)|%29){0,5}(\\+|%(?:20|09|0[a-d]|a0|c2%a0)|(?>(?:/|%2f)(?:\\*|%2a)(?!(?:!|%21))[^&]{0,60}?(?:\\*|%2a)(?:/|%2f))|(?:/|%2f)(?:\\*|%2a)(?:!|%21)[0-9]{0,6}+|(?:\\*|%2a)(?:/|%2f)){0,8}+(or|and|\\|\\||%7c%7c|%26%26)(\\+|%(?:20|09|0[a-d]|a0|c2%a0)|(?>(?:/|%2f)(?:\\*|%2a)(?!(?:!|%21))[^&]{0,60}?(?:\\*|%2a)(?:/|%2f))|(?:/|%2f)(?:\\*|%2a)(?:!|%21)[0-9]{0,6}+|(?:\\*|%2a)(?:/|%2f)){1,8}+(not(\\+|%(?:20|09|0[a-d]|a0|c2%a0)|(?>(?:/|%2f)(?:\\*|%2a)(?!(?:!|%21))[^&]{0,60}?(?:\\*|%2a)(?:/|%2f))|(?:/|%2f)(?:\\*|%2a)(?:!|%21)[0-9]{0,6}+|(?:\\*|%2a)(?:/|%2f)){1,8}+)?((\\(|%28)|('|%(?:25){0,3}27|\"|%(?:25){0,3}22)){0,5}[a-z0-9_]{1,20}(('|%(?:25){0,3}27|\"|%(?:25){0,3}22)|(\\)|%29)){0,5}(\\+|%(?:20|09|0[a-d]|a0|c2%a0)|(?>(?:/|%2f)(?:\\*|%2a)(?!(?:!|%21))[^&]{0,60}?(?:\\*|%2a)(?:/|%2f))|(?:/|%2f)(?:\\*|%2a)(?:!|%21)[0-9]{0,6}+|(?:\\*|%2a)(?:/|%2f)){0,8}+(=|%3d|<|>|%3c|%3e|like(\\+|%(?:20|09|0[a-d]|a0|c2%a0)|(?>(?:/|%2f)(?:\\*|%2a)(?!(?:!|%21))[^&]{0,60}?(?:\\*|%2a)(?:/|%2f))|(?:/|%2f)(?:\\*|%2a)(?:!|%21)[0-9]{0,6}+|(?:\\*|%2a)(?:/|%2f)){1,8}+('|%(?:25){0,3}27|\"|%(?:25){0,3}22))" },
              { "form": "(('|%(?:25){0,3}27|\"|%(?:25){0,3}22)|[0-9]|(\\)|%29))(\\+|%(?:20|09|0[a-d]|a0|c2%a0)|(?>(?:/|%2f)(?:\\*|%2a)(?!(?:!|%21))[^&]{0,60}?(?:\\*|%2a)(?:/|%2f))|(?:/|%2f)(?:\\*|%2a)(?:!|%21)[0-9]{0,6}+|(?:\\*|%2a)(?:/|%2f)){1,8}+order(\\+|%(?:20|09|0[a-d]|a0|c2%a0)|(?>(?:/|%2f)(?:\\*|%2a)(?!(?:!|%21))[^&]{0,60}?(?:\\*|%2a)(?:/|%2f))|(?:/|%2f)(?:\\*|%2a)(?:!|%21)[0-9]{0,6}+|(?:\\*|%2a)(?:/|%2f)){1,8}+by(\\+|%(?:20|09|0[a-d]|a0|c2%a0)|(?>(?:/|%2f)(?:\\*|%2a)(?!(?:!|%21))[^&]{0,60}?(?:\\*|%2a)(?:/|%2f))|(?:/|%2f)(?:\\*|%2a)(?:!|%21)[0-9]{0,6}+|(?:\\*|%2a)(?:/|%2f)){1,8}+[0-9]{1,3}(\\+|%(?:20|09|0[a-d]|a0|c2%a0)|(?>(?:/|%2f)(?:\\*|%2a)(?!(?:!|%21))[^&]{0,60}?(?:\\*|%2a)(?:/|%2f))|(?:/|%2f)(?:\\*|%2a)(?:!|%21)[0-9]{0,6}+|(?:\\*|%2a)(?:/|%2f)){0,8}+(--|%23)" },
              { "form": ";(?:\\+|/\\*(?:[^*&]|\\*(?!/)){0,60}+\\*/){0,8}+(?:delete(?:\\+|/\\*(?:[^*&]|\\*(?!/)){0,60}+\\*/){1,8}+from|insert(?:\\+|/\\*(?:[^*&]|\\*(?!/)){0,60}+\\*/){1,8}+into|drop(?:\\+|/\\*(?:[^*&]|\\*(?!/)){0,60}+\\*/){1,8}+(?:table|view|schema|database|function|role|user)|truncate(?:\\+|/\\*(?:[^*&]|\\*(?!/)){0,60}+\\*/){1,8}+[a-z]|alter(?:\\+|/\\*(?:[^*&]|\\*(?!/)){0,60}+\\*/){1,8}+(?:table|role|user)|create(?:\\+|/\\*(?:[^*&]|\\*(?!/)){0,60}+\\*/){1,8}+(?:table|role|user|function|extension)|update(?:\\+|/\\*(?:[^*&]|\\*(?!/)){0,60}+\\*/){1,8}+[a-z0-9_.\"]{1,60}+(?:\\+|/\\*(?:[^*&]|\\*(?!/)){0,60}+\\*/){1,8}+set|copy(?:\\+|/\\*(?:[^*&]|\\*(?!/)){0,60}+\\*/){1,8}+[^&]{1,100}?(?:from|to)(?:\\+|/\\*(?:[^*&]|\\*(?!/)){0,60}+\\*/){1,8}+|exec(?:ute)?(?:\\+|/\\*(?:[^*&]|\\*(?!/)){0,60}+\\*/){1,8}+(?:xp_|sp_|immediate|\\()|declare(?:\\+|/\\*(?:[^*&]|\\*(?!/)){0,60}+\\*/){1,8}+@|select(?:\\+|/\\*(?:[^*&]|\\*(?!/)){0,60}+\\*/){1,8}+(?:[a-z_]{1,40}+\\(|\\*|null|case(?:\\+|/\\*(?:[^*&]|\\*(?!/)){0,60}+\\*/){1,8}+))" }
          ] } },

        { "name": "unwanted-bots", "action": "deny", "mode": "shadow",
          "note": "crawlers that bring nothing to a given site; the usual SEO examples, extend from your own logs, remove mode to enforce",
          "when": { "ua": "AhrefsBot|SemrushBot|MJ12bot" } },

        { "name": "cloud-no-cookies", "action": "deny", "unless": [ "trustedBot" ],
          "when": { "ipList": "cloudASN", "headerMissing": [ "cookie" ] } },

        { "name": "global-ratelimit", "action": "ratelimit",
          "note": "above the challenge tiers on purpose: rules are first-match, so a client looping on a challenge must still be counted here. sessionCookie: jsessionid for J2EE sessions, cfid for engine sessions",
          "unless": [ "trustedBot", "internalIP" ],
          "limit": "20/3s", "limitWithSession": "60/3s", "sessionCookie": "jsessionid", "key": "ip",
          "message": "Too many requests, retry in {duration} seconds" },

        { "name": "chrome-no-secfetch", "action": "challenge", "respectChallenge": false, "unless": [ "trustedBot", "internalIP", "ipList:googleCrawler" ],
          "note": "Chrome 89+ always sends sec-fetch-dest to an https origin; a valid cookie does not excuse its absence",
          "when": { "ua": "Chrome/(89|9[0-9]|\\d{3,})\\.", "headerMissing": [ "sec-fetch-dest" ] } },

        { "name": "safari-no-secfetch", "action": "challenge", "respectChallenge": false, "unless": [ "trustedBot", "internalIP", "ipList:googleCrawler" ],
          "when": { "ua": "Version/(1[6-9]|[2-9][0-9])\\.", "header": { "user-agent": "Safari/" }, "headerNot": { "user-agent": "Chrome/|CriOS/" }, "headerMissing": [ "sec-fetch-dest" ] } }
    ]
}
--->
