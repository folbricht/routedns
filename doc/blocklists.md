# Blocklists

[Guide index](configuration.md) | [Overview](overview.md) | [Listeners](listeners.md) | [Routing](routing.md) | **Blocklists** | [Caching and Performance](caching.md) | [Failover and Load Balancing](groups.md) | [Modifiers](modifiers.md) | [Responders](responders.md) | [Lua Scripting](scripting.md) | [DNSSEC and Rate Limiting](security.md) | [Logging](observability.md) | [Resolvers](resolvers.md) | [Templates](templates.md)

**On this page:** [Query Blocklist](#query-blocklist) | [Response Blocklist](#response-blocklist) | [Client Blocklist](#client-blocklist)

## Query Blocklist

`type = "blocklist-v2"`

Query blocklists can be added to resolver-chains to prevent further processing of queries (return NXDOMAIN or spoofed IP) or to send queries to different resolvers if the query name matches a rule on the blocklist. A blocklist can have multiple rule-sets, with different formats. In its simplest form, the blocklist has just one upstream resolver and forwards anything that does not match its rules. If a query matches, it'll be answered with NXDOMAIN or a spoofed IP, depending on what blocklist format is used.

The blocklist group supports 7 types of blocklist formats:

- `regexp` - The entire query string is matched against a list of regular expressions and NXDOMAIN returned if a match is found. See [Syntax](https://github.com/google/re2/wiki/Syntax) for details on what is supported. Only load lists in this format from servers you trust, and via HTTPS. Regular expressions can be made to use a lot of memory, and even a small list can be enough to crash RouteDNS. Prefer the `domain` formats for lists from others.
- `domain` - A list of domains with some wildcard capabilities. Also results in an NXDOMAIN. Entries in the list are matched as follows:
  - `domain.com` matches just domain.com and no sub-domains.
  - `.domain.com` matches domain.com and all sub-domains.
  - `*.domain.com` matches all subdomains but not domain.com. Only one wildcard (at the start of the string) is allowed.
- `domain-subdomain` - Like `domain`, but bare entries (e.g. `domain.com`) match the apex *and* all sub-domains. `.domain.com` is unchanged. `*.domain.com` still matches sub-domains only and can be used as a per-entry opt-out. Designed for blocklists such as hagezi's "Wildcard Domains" lists where every line is meant to block apex + sub-domains.
- `domain-compact` - Like `domain`, and `domain-subdomain-compact` like `domain-subdomain`, but storing a fingerprint of each rule rather than the rule itself. Roughly a quarter of the memory, at the cost of a very occasional false match. See [Compact domain formats](#compact-domain-formats).
- `hosts` - A blocklist in hosts-file format. If a non-zero IP address is provided for a record, the response is spoofed rather than returning NXDOMAIN. Names pointed at an unspecified address (`0.0.0.0` or `::`) have nothing to spoof and are held the same way the `domain` format holds its rules, so a list written that way costs what it would in that format. A list that sinkholes to `127.0.0.1` instead is spoofing that address, and its names are held individually so that they can be answered with it. PTR queries are answered from the names that carry an address; no reverse lookup is recorded for an unspecified address, since every blocked name in a list would share the one entry.
- `mac` - A blocklist of MAC addresses in the form `01:23:34:ab:bc:de` representing the MAC address of a client. The query is expected to contain the value of the client's MAC in EDNS0 option 65001.

In addition to reading the blocklist rules from the configuration file, routedns supports reading from the local filesystem and from remote servers via HTTP(S). Use the `blocklist-source` property of the blocklist to provide a list of blocklists of different formats, either local files or URLs. The `blocklist-refresh` property can be used to specify a reload-period (in seconds). If no `blocklist-refresh` period is given, the blocklist will only be loaded once at startup. The following example loads a regexp blocklist via HTTP once a day.

To override the blocklist filtering behavior, the properties `allowlist`, `allowlist-format`, `allowlist-source` and `allowlist-refresh` can be used to define inverse filters. They are used just like the equivalent blocklist-options, but are effectively inverting its behavior. A query matching a rule on the allowlist will be passing through the blocklist and not be blocked.

### Compact domain formats

`domain-compact` and `domain-subdomain-compact` accept exactly the same rules as `domain` and `domain-subdomain`, and match them the same way. The difference is that they do not store the rules. Each node of the rule tree is kept as a 60 bit fingerprint of the name it stands for, with the four bits that say what the rule matches packed alongside it, which is 8 bytes per node and no text at all. A 2 million rule list takes about 17 MB instead of about 72 MB, and a 274 thousand rule list about 3 MB instead of 11 MB. Lookups are a little quicker where a query matches and a few percent slower where it does not.

The rule reported in logs is rebuilt from the query name, not read back from the database, which is why the rules themselves are not needed.

Building the database is cheaper as well as the result being smaller, which matters on a device where the peak during a list refresh is what runs it out of memory: about 37 MB above the rules themselves for a 2 million rule list, against 209 MB for the exact format.

**What can go wrong.** A name that is on the list can never be missed: it always hashes to its own entry, and an entry only ever gains flags, never loses them. What can happen is the reverse, a name that nobody listed whose fingerprint happens to equal one that is, and it is then treated as though it were on the list.

The chance of that is the number of entries divided by 2^60, per label of the query, since a name is looked up one label at a time and each label is another chance. For a typical three or four label name:

| list size | chance per query | at 100 queries/second | at 1000 queries/second |
| --- | --- | --- | --- |
| 274 thousand rules | 1 in 800 billion | one every 260 years | one every 26 years |
| 2 million rules | 1 in 140 billion | one every 46 years | one every 5 years |

When it does happen, one name that should have resolved is answered as a block instead, exactly as though a rule covered it. It is easy to recognise: the rule named in the log is rebuilt from the query, so it will be a suffix of the queried name that does not appear anywhere in the list.

**How long it lasts.** The fingerprints are seeded afresh every time a list is loaded, so a list with `blocklist-refresh` set loses a collision at the next refresh, and any list loses it on a restart. Without a refresh interval the list is built once at startup, so a collision lasts as long as the process does. The same seeding is what stops a colliding name from being worked out in advance by someone who wants a particular name blocked.

**The rarer, larger case.** The entries cover every node of the rule tree, including the interior ones a query passes through on its way down, `com` among them. If an interior node collides with a rule that covers sub-domains, everything under that node is blocked rather than a single name. This is much rarer than one wrong name, because there are far fewer interior nodes than rules: on a 274 thousand rule list it takes one build in 56 million for an interior node and one in 6 billion for a whole top-level domain, and on a 2 million rule list, where the interior nodes are only the couple of dozen top-level domains, one build in 30 billion. Two ordinary rules colliding with each other is likelier, one build in 19 million and one in 600 thousand respectively, and only widens what one of the two names blocks.

**Allowlists reverse the consequence.** These formats can be used for `allowlist-format` too, and there a false match does not block a name, it lets one through: a query that no allowlist rule covers bypasses the blocklist. Same odds, opposite direction, so prefer the exact `domain` formats for an allowlist unless memory forces otherwise.


### Configuration

Query blocklists are instantiated with `type = "blocklist-v2"` in the groups section of the configuration.

Options:

- `resolvers` - Array of upstream resolvers, only one is supported.
- `blocklist-resolver` - Alternative resolver for queries matching the blocklist, rather than responding with NXDOMAIN. Optional.
- `blocklist-format` - The format the blocklist is provided in. Only used if `blocklist-source` is not provided. Can be `regexp`, `domain`, `domain-subdomain`, `domain-compact`, `domain-subdomain-compact`, or `hosts`. Defaults to `regexp`.
- `blocklist-refresh` - Time interval (in seconds) in which external (remote or local) blocklists are reloaded. Optional.
- `blocklist-source` - An array of blocklists, each with `format`, `source` and optionally `name`. The name is used in logs, and sent to clients if an `edns0-ede` text has `{{ .Blocklist }}`. It defaults to `source`, for URLs without user, password and query. Set a name if the path of the URL is secret.
- `allowlist-resolver` - Alternative resolver for queries matching the allowlist, rather than forwarding to the default resolver.
- `allowlist-format` - The format the allowlist is provided in. Only used if `allowlist-source` is not provided. Can be `regexp`, `domain`, `domain-subdomain`, `domain-compact`, `domain-subdomain-compact`, or `hosts`. Defaults to the value of `blocklist-format`, which is itself `regexp` by default.
- `allowlist-refresh` - Time interval (in seconds) in which external allowlists are reloaded. Optional.
- `allowlist-source` - An array of allowlists, each with `format`, `source`, and optionally `cache-dir` or `allow-failure`.
- `edns0-ede` - Optional, include an extended error code in the response if it's blocked. Only used when the response is blocked, not when it's spoofed. The value is a struct with two keys, `code` (number) and `text` (string). Possible values for `code` are defined in [rfc8914](https://datatracker.ietf.org/doc/html/rfc8914) while `text` can carry additional information that is displayed by `dig` for example. The `text` value is a template that has access to a number of fields of query to allow customizing the response based on data in the query. See [Templates](templates.md#templates) for details. Simple placeholders in `text` would be `{{ .Question }}` for the question in the query or `{{ .ID }}` to be replaced with the query ID.

When using the `cache-dir` option on a list that loads rules via HTTP, the results are cached into a file in the given directory. The filename is the URL of the source hashed with SHA256 so multiple blocklists can be cached in the same directory. If a cached file exists on startup, it is used instead of refreshing the list from the remote location (slowing down startup). As with the cache `filename` option, a new file is created with mode `0600` and an existing one keeps whatever mode it already has. When running under the systemd unit shipped with the packages, use a path under `/var/cache/routedns`; see [Writable Paths](overview.md#writable-paths).

To avoid errors at startup when for example a remote blocklist isn't available, the `allow-failure` option can be used. Any errors encountered will be logged but not cause a failure to start, and the list is left empty. This covers a list that can't be read as well as one carrying a rule that can't be parsed. If a failure occurs during runtime, the previous ruleset will be reused.

Lists loaded via HTTP can have a size of up to 64 MB, for compressed responses that's the size after decompression. Loading a larger one is a failure. Local files have no limit. Redirects are followed, but not from HTTPS to HTTP.

### Examples

Simple blocklist with static regexp rules defined in the configuration:

```toml
[groups.my-blocklist]
type             = "blocklist-v2"
resolvers        = ["upstream-resolver"] # Anything that passes the filter is sent on to this resolver
blocklist-format ="regexp"               # "domain", "hosts" or "regexp", defaults to "regexp"
blocklist        = [                     # Define the names to be blocked
  '(?i)(^|\.)evil\.com\.$',
  '(^|\.)unsafe[123]\.org\.$',
]
```

Simple blocklist with static `domain`-format rule in the configuration. This will respond with an extended error code and a message containing the question name.

```toml
[groups.my-blocklist]
type             = "blocklist-v2"
resolvers        = ["upstream-resolver"]
blocklist-format = "domain"
edns0-ede        = {code = 15, text = "Blocked {{ .Question }} because rule {{ .BlocklistRule }} on {{ .Blocklist}}"}
blocklist = [
  'domain1.com',               # Exact match
  '.domain2.com',              # Exact match and all sub-domains
  '*.domain3.com',             # Only match sub-domains
]
```

Blocklist using the `domain-subdomain` format. Bare entries match the apex *and* all sub-domains, so a single line such as `evil.com` blocks `evil.com`, `www.evil.com`, etc. A `*.opt-out.com` entry can still be used to block sub-domains only and leave the apex resolvable. Useful for lists like hagezi's "Wildcard Domains" where every line is meant to apply to apex + sub-domains.

```toml
[groups.my-blocklist]
type             = "blocklist-v2"
resolvers        = ["upstream-resolver"]
blocklist-format = "domain-subdomain"
blocklist = [
  'evil.com',         # Blocks evil.com and all sub-domains
  'facebook.com',     # Blocks facebook.com and all sub-domains
  '*.opt-out.com',    # Blocks sub-domains only; apex still resolves
]
```

A blocklist of type `hosts` can be used to spoof IP addresses:

```toml
[groups.my-blocklist]
type             = "blocklist-v2"
resolvers        = ["upstream-resolver"]
blocklist-format = "hosts"
blocklist = [
  '127.0.0.1 www.domain1.com',  # Spoofed
  '0.0.0.0   www.domain2.com',  # NXDOMAIN if matched
]
```

Blocklist that loads two rule-sets. One from an HTTP server, the other from a file on disk. Both are reloaded once a day. A `name` can be provided which will be used in logs instead of `source`.

```toml
[groups.cloudflare-blocklist]
type = "blocklist-v2"
resolvers = ["cloudflare-dot"]
blocklist-refresh = 86400
blocklist-source = [
   {name = "cbuijs/blocklist", format = "domain", source = "https://raw.githubusercontent.com/cbuijs/accomplist/main/malicious-dom/routedns.blocklist.domain.list"},
   {format = "regexp", source = "/path/to/local/regexp.list"},
]
```

Remote blocklist that is cached to local disk (`cache-dir="/var/cache/routedns"`) and loaded from it at startup. It also ignores failures to load the remote blocklist and does not prevent startup.

```toml
[groups.cloudflare-blocklist]
type = "blocklist-v2"
resolvers = ["cloudflare-dot"]
blocklist-refresh = 86400
blocklist-source = [
   {format = "domain", source = "https://raw.githubusercontent.com/cbuijs/accomplist/main/malicious-dom/routedns.blocklist.domain.list", cache-dir = "/var/cache/routedns", allow-failure = true},
]
```

Blocklist that loads 2 remote blocklists daily, and also defines a local allowlist which overrides the blocklist rules. Anything matching a rule on the allowlist is forwarded to an alternative resolver or modifier, `"trusted-resolver"` in this case (not shown in the example).

```toml
[groups.cloudflare-blocklist]
type = "blocklist-v2"
resolvers = ["cloudflare-dot"]
blocklist-refresh = 86400
blocklist-source = [
   {format = "domain", source = "https://raw.githubusercontent.com/cbuijs/accomplist/main/malicious-dom/routedns.blocklist.domain.list"},
   {format = "domain", source = "https://raw.githubusercontent.com/cbuijs/accomplist/main/easylist/routedns.blocklist.domain.list"},
]
allowlist-resolver = "trusted-resolver" # Send anything on the allowlist to a different upstream resolver (optional)
allowlist-refresh = 86400
allowlist-source = [
   {format = "domain", source = "/path/to/trustworthy.list"},
]
```

Example config files: [blocklist-regexp.toml](../cmd/routedns/example-config/blocklist-regexp.toml), [block-split-cache.toml](../cmd/routedns/example-config/block-split-cache.toml), [blocklist-domain.toml](../cmd/routedns/example-config/blocklist-domain.toml), [blocklist-hosts.toml](../cmd/routedns/example-config/blocklist-hosts.toml), [blocklist-local.toml](../cmd/routedns/example-config/blocklist-local.toml), [blocklist-remote.toml](../cmd/routedns/example-config/blocklist-remote.toml), [blocklist-allow.toml](../cmd/routedns/example-config/blocklist-allow.toml), [blocklist-resolver.toml](../cmd/routedns/example-config/blocklist-resolver.toml), [blocklist-domain-ede.toml](../cmd/routedns/example-config/blocklist-domain-ede.toml), [blocklist-mac.toml](../cmd/routedns/example-config/blocklist-mac.toml)

## Response Blocklist

`type = "response-blocklist-ip"` or `type = "response-blocklist-name"`

Rather than filtering queries, response blocklists evaluate the response to a query and block anything that matches a filter-rule. There are two kinds of response blocklists: `response-blocklist-ip` and `response-blocklist-name`.

- `response-blocklist-ip` blocks based on IP addresses in the response, by network IP (in CIDR notation) or geographical location. That includes the address hints in HTTPS and SVCB records.
- `response-blocklist-name` filters based on domain names in CNAME, MX, NS, PTR and SRV records. The strings of a TXT record are matched as one text, without anything in between.

### Configuration

The configuration options of response blocklists are very similar to that of [query blocklists](#query-blocklist) with the exception of the `allowlists-*` options which are not supported in response blocklists.

Response blocklists are instantiated with `type = "response-blocklist-ip"` or `type = "response-blocklist-name"` in the groups section of the configuration.

Options:

- `resolvers` - Array of upstream resolvers, only one is supported.
- `blocklist-resolver` - Alternative resolver for responses matching a rule, the query will be re-sent to this resolver. Optional.
- `blocklist-format` - The format the blocklist is provided in. Only used if `blocklist-source` is not provided.
  - For `response-blocklist-ip`, the value can be `cidr`, `location`, or `asn`. Defaults to `cidr`.
  - For `response-blocklist-name`, the value can be `regexp`, `domain`, or `hosts`. Defaults to `regexp`. With `regexp`, responses with more than 64 KB of text in the records to match fail with SERVFAIL, since matching them could take too long.
- `blocklist-refresh` - Time interval (in seconds) in which external (remote or local) blocklists are reloaded. Optional.
- `blocklist-source` - An array of blocklists, each with `format`, `source` and optionally `cache-dir` (see notes for [Query Blocklist](#query-blocklist)) as well as `name` which assigns a name to the list used in logs (defaults to `source`, for URLs without user, password and query).
- `filter` - If set to `true` in `response-blocklist-ip`, matching records will be removed from responses rather than the whole response. Of HTTPS and SVCB records, only the matching address hints are removed. If there is no answer record left after applying the filter, NXDOMAIN will be returned unless an alternative `blocklist-resolver` is defined.
- `inverted` - Inverts the behavior of the blocklist. If set to `true`, only IPs that are on the blocklist are allowed and responses containing an IP not on the blocklist are blocked. Can be combined with `filter` to remove any IPs not on the blocklist from the response.
- `location-db` - If location- or ASN-based IP blocking is used, this specifies the GeoIP data file to load. Optional. Defaults to `/usr/share/GeoIP/GeoLite2-City.mmdb` for `location` and `/usr/share/GeoIP/GeoLite2-ASN.mmdb` for `asn`.
- `edns0-ede` - Optional, include an extended error code in the response if it's blocked. Only used when the response is blocked, not when it's spoofed. The value is a struct with two keys, `code` (number) and `text` (string). Possible values for `code` are defined in [rfc8914](https://datatracker.ietf.org/doc/html/rfc8914) while `text` can carry additional information that is displayed by `dig` for example. The `text` value is a template that has access to a number of fields of query to allow customizing the response based on data in the query. See [Templates](templates.md#templates) for details. Simple placeholders in `text` would be `{{ .Question }}` for the question in the query or `{{ .ID }}` to be replaced with the query ID.

Location-based blocking requires a list of GeoName IDs of geographical entities (Continent, Country, City or Subdivision) and the GeoName ID, like `2750405` for Netherlands. The GeoName ID can be looked up in [https://www.geonames.org/](https://www.geonames.org/). Locations are read from a MAXMIND GeoIP2 database that either has to be present in `/usr/share/GeoIP/GeoLite2-City.mmdb` or is configured with the `location-db` option. Similarly, using a different location database (`/usr/share/GeoIP/GeoLite2-ASN.mmdb`) it is possible to block IP responses located in specific ASNs (Autonomous System Number). `blocklist-format` should be set to `asn` in that case.

IPv6 addresses with the NAT64 prefix `64:ff9b::/96` have the location and ASN of the IPv4 address in them. Other NAT64 prefixes are not recognized.

### Examples

Simple response blocklists with static rules in the configuration file.

```toml
[groups.cloudflare-blocklist]
type                = "response-blocklist-ip"
resolvers           = ["cloudflare-dot"]
blocklist           = [
  '127.0.0.0/24',
  '157.240.0.0/16',
]
```

```toml
[groups.cloudflare-blocklist]
type             = "response-blocklist-name"
resolvers        = ["cloudflare-dot"]
blocklist-format = "domain"
blocklist        = [
  'ns.evil.com',
  '*.acme.test',
]
```

Response blocklists that use local or remote rule-sets with periodic refresh.

```toml
[groups.cloudflare-blocklist]
type              = "response-blocklist-ip"
resolvers         = ["cloudflare-dot"]
blocklist-refresh = 86400
blocklist-source  = [
  {source = "./example-config/cidr.txt"},
  {source = "https://host/block.cidr.txt"},
]
```

```toml
[groups.cloudflare-blocklist]
type              = "response-blocklist-name"
resolvers         = ["cloudflare-dot"]
blocklist-refresh = 86400
blocklist-source  = [
  {format = "domain", source = "./example-config/domains.txt"},
]
```

Response blocklist that is cached on local disk for faster startup. By default, logs will contain the source (in this case the URL) of a match, but different name can be specified with `name`.

```toml
[groups.cloudflare-blocklist]
type              = "response-blocklist-ip"
resolvers         = ["cloudflare-dot"]
blocklist-refresh = 86400
blocklist-source  = [
  {name = "my-block-list", source = "https://host/block.cidr.txt", cache-dir="/var/cache/routedns"},
]
```

Response blocklist based on IP geo-location. Remote and multiple blocklists are supported as well.

```toml
[groups.cloudflare-blocklist]
type                = "response-blocklist-ip"
resolvers           = ["cloudflare-dot"]
blocklist-format    = "location"
blocklist           = [
  "6255148", # Europe
  "2017370", # Russia
  "2158177", # Melbourne
]
```

Response blocklist based on ASN of the IP. The ASNs of the organizations to be blocked must be provided as an array of string.

```toml
[groups.cloudflare-blocklist]
type                = "response-blocklist-ip"
resolvers           = ["cloudflare-dot"]
blocklist-format    = "asn"
blocklist           = [
  "15169", # Google
]
```

Example config files: [response-blocklist-ip.toml](../cmd/routedns/example-config/response-blocklist-ip.toml), [response-blocklist-name.toml](../cmd/routedns/example-config/response-blocklist-name.toml), [response-blocklist-ip-remote.toml](../cmd/routedns/example-config/response-blocklist-ip-remote.toml), [response-blocklist-name-remote.toml](../cmd/routedns/example-config/response-blocklist-name-remote.toml), [response-blocklist-ip-resolver.toml](../cmd/routedns/example-config/response-blocklist-ip-resolver.toml), [response-blocklist-name-resolver.toml](../cmd/routedns/example-config/response-blocklist-name-resolver.toml), [response-blocklist-geo.toml](../cmd/routedns/example-config/response-blocklist-geo.toml), [response-blocklist-asn.toml](../cmd/routedns/example-config/response-blocklist-asn.toml)

## Client Blocklist

`type = "client-blocklist"`

Client blocklists match the IP of the client instead of responses. By default, a client on the blocklist will receive a REFUSED, though other responses can be configured by combining it with a `static-responder`. The same kinds of lists as with [response-blocklist-ip](#response-blocklist) are supported. This includes CIDR lists, static in configuration, on local disk or remote via HTTP. Also, geo location based blocklists are supported.

### Configuration

The configuration options of client blocklists are very similar to that of [response blocklists](#response-blocklist) with the exception of the `filter` and `edns0-ede` options.

Client blocklists are instantiated with `type = "client-blocklist"`.

Options:

- `resolvers` - Array of upstream resolvers, only one is supported.
- `blocklist-resolver` - Alternative resolver for responses matching a rule, the query will be re-sent to this resolver. Optional.
- `blocklist-format` - The format the blocklist is provided in. Only used if `blocklist-source` is not provided. Values can be `cidr`, `location`, or `asn`. Defaults to `cidr`.
- `blocklist-refresh` - Time interval (in seconds) in which external (remote or local) blocklists are reloaded. Optional.
- `blocklist-source` - An array of blocklists, each with `format` and `source` and optionally `name`.
- `inverted` - Inverts the behavior of the blocklist. If set to `true`, only clients that are on the blocklist are allowed and all others are blocked. Queries that don't have a client IP, like those received by an ODoH listener, are always allowed.
- `location-db` - If location- or ASN-based IP blocking is used, this specifies the GeoIP data file to load. Optional. Defaults to `/usr/share/GeoIP/GeoLite2-City.mmdb` for `location` and `/usr/share/GeoIP/GeoLite2-ASN.mmdb` for `asn`.
- `use-ecs` - If set to true, will use the IP address in the client's ECS record instead of the real IP. Can be used to simulate queries from other source IPs. The address should be set to the IP, not a subnet for this to work. Uses the last one if there are several ECS records, and the client's real IP if there are none or the address was left out (prefix length 0). Since clients can send any address, only use this if something in front of it, like another DNS server, sets the ECS record. Otherwise it's possible for clients to get around the blocklist, in particular if `inverted` is used to limit access.

### Examples

Simple client blocklists that responds with DROP to all queries from one network source

```toml
[groups.cloudflare-blocklist]
type                = "client-blocklist"
resolvers           = ["cloudflare-dot"]
blocklist           = [
  '157.240.0.0/16',
]
```

This client blocklist uses the `blocklist-resolver` option to send queries from matching clients to a resolver that drops the query.

```toml
[groups.cloudflare-blocklist]
type                = "client-blocklist"
resolvers           = ["cloudflare-dot"]
blocklist-resolver  = "drop-all"
blocklist           = [
  '157.240.0.0/16',
]

[groups.drop-all]
type = "drop"
```

Only allow clients from the local network, everyone else gets a REFUSED response.

```toml
[groups.local-clients]
type                = "client-blocklist"
resolvers           = ["cloudflare-dot"]
inverted            = true
blocklist           = [
  '127.0.0.0/8',
  '192.168.0.0/16',
]
```

Example config files: [client-blocklist.toml](../cmd/routedns/example-config/client-blocklist.toml), [client-blocklist-refused.toml](../cmd/routedns/example-config/client-blocklist-refused.toml), [client-blocklist-geo.toml](../cmd/routedns/example-config/client-blocklist-geo.toml)
