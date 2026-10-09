# GeoLite2 Country Database

Place the MaxMind GeoLite2 Country database in this folder:

    GeoLite2-Country.mmdb

The plugin looks for it at `assets/geoip/GeoLite2-Country.mmdb` and uses it via
the `geoip2/geoip2` Composer package.

## How to download

1. Create a free MaxMind account at https://www.maxmind.com/en/geolite2/signup
2. Download the **GeoLite2 Country** database (binary `.mmdb` format)
3. Upload `GeoLite2-Country.mmdb` to this folder

## Fallback

When the database is missing, country lookups fall back to the free
`ip-api.com` endpoint (limited to status + country code, 1-hour transient
cache). No lookup is performed for private/reserved IP ranges.

Note: GeoLite2 databases are distributed under the GeoLite2 EULA and must be
refreshed periodically (MaxMind publishes updates weekly).
